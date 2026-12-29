//! Run representative source trees through the normal analysis entry points.
//!
//! Use these cases to verify discovery, bounded scanning, and the findings or diagnostics a caller gets back.
//! Each case describes a scan contract without relying on the full project layout.

use super::*;

/// A representative Rust scan still reports findings from several core rule families.
#[test]
pub(crate) fn analysis_finds_core_rust_smells() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let rust_file = dir.path().join("bad.rs");
    fs::write(
        &rust_file,
        [
            r#"pub struct Bad {
    pub name: String,
}

impl Bad {
    pub fn process(a: bool, b: Vec<String>, c: String, d: String, e: String, f: String, g: String, h: String) {
        if a {
            "#,
            PROCESS_COMMAND_NEW,
            r#"("sh").arg("-c").arg(c).spawn().unwrap();
        }
        println!("{}{}{}", d, e, f);
    }
}

#[test]
fn test_no_assert() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}
"#,
        ]
        .concat(),
    )
    .expect("fixture write");
    let report = analyse_project_paths(dir.path(), vec![PathBuf::from(".")]);

    let rule_ids: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    assert!(rule_ids.contains("security.process-command"));
    assert!(rule_ids.contains("size.parameter-count"));
    assert!(!rule_ids.contains("test-quality.sleep-in-test"));
}

/// Keep the shipped sample useful for checking a fresh CLI install.
#[test]
pub(crate) fn fixture_scan_contract_preserves_existing_sample_findings() {
    let _guard = analysis_lock();
    let report = analyse_test_paths(vec![PathBuf::from("fixtures/sample.rs")]);

    assert_only_partial_context_diagnostic(&report);
    assert_eq!(report.summary.total, report.findings.len());
    // Security rules skip the fixtures path, so the sample's secret and shell command are counted as skipped.
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|finding| finding.file_path == "fixtures/sample.rs")
            .count(),
        4
    );
    let skipped_rules: Vec<(&str, usize)> = report
        .suppressions
        .iter()
        .filter(|row| row.config_key == "builtInTestPath" && row.paths == ["fixtures/sample.rs"])
        .map(|row| (row.rule.as_str(), row.suppressed))
        .collect();
    assert_eq!(
        skipped_rules,
        vec![
            ("security.process-command", 1),
            ("sensitive-data.aws-access-key", 1)
        ]
    );

    let expected = [
        (
            "docs.missing-public-doc",
            Severity::Advisory,
            "fixtures/sample.rs",
            Some(1),
            Some("SampleAnalyzer"),
            "33f9dd5201230832",
        ),
        (
            "docs.missing-public-doc",
            Severity::Advisory,
            "fixtures/sample.rs",
            Some(7),
            Some("process"),
            "44dc31cc3f2fddf6",
        ),
        (
            // Eight parameters against the limit of 7 sit under one and a half times it: a lower-band notice.
            "size.parameter-count",
            Severity::Advisory,
            "fixtures/sample.rs",
            Some(7),
            Some("process"),
            "ec04a7b3fcf15f6d",
        ),
        (
            "waste.unwrap-expect",
            Severity::Advisory,
            "fixtures/sample.rs",
            Some(11),
            None,
            "80bf1a6b54a67ccf",
        ),
    ];

    for (rule_id, severity, path, line, symbol, fingerprint) in expected {
        assert!(
            report.findings.iter().any(|finding| {
                finding.rule_id == rule_id
                    && finding.severity == severity
                    && finding.file_path == path
                    && finding.line == line
                    && finding.symbol.as_deref() == symbol
                    && finding.fingerprint == fingerprint
            }),
            "missing expected fixture finding `{rule_id}` at {path}:{line:?}"
        );
    }
}

/// Point a reviewer to the source item they need to inspect, even after blank lines move.
#[test]
pub(crate) fn block_findings_anchor_on_the_item_not_the_blank_line_above_it() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let rust_file = dir.path().join("anchors.rs");

    // Two items separated by a blank line, the layout every Rust file uses. The old prefix
    // walk crossed that separator and reported the blank line, which belongs to the function above.
    let source = r#"pub fn first() -> usize {
    1
}

/// Doc line for second.
pub fn second(alpha: usize, beta: usize) -> usize {
    alpha + beta
}

#[test]
fn third() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}
"#;
    fs::write(&rust_file, source).expect("fixture write");

    let report = analyse_project_paths(dir.path(), vec![PathBuf::from(".")]);
    let lines: Vec<&str> = source.lines().collect();

    assert!(
        !report.findings.is_empty(),
        "the anchor fixture produced no findings, so it could not prove where one lands"
    );

    // The claim is about the source text at the reported line, not about which rules happened to fire.
    for finding in &report.findings {
        let Some(line) = finding.line else {
            continue;
        };
        let text = lines.get(line - 1).copied().unwrap_or_default();
        assert!(
            !text.trim().is_empty(),
            "`{}` anchors on blank line {line}; block anchors must land on the item's own first line",
            finding.rule_id
        );
    }

    // `second` carries a doc comment, so its block starts at the doc line, but its findings land on the signature
    // line below it, never on the blank line above.
    let second = report
        .findings
        .iter()
        .find(|finding| finding.symbol.as_deref() == Some("second"))
        .expect("a finding on `second`");

    assert_eq!(
        second.line,
        Some(6),
        "`second` must anchor on its `pub fn second` line, not its doc line 5 or the blank line 4"
    );
}

/// Parse ordinary Rust constructs without treating their embedded text as separate items.
#[test]
pub(crate) fn parser_handles_raw_strings_macros_impls_and_test_attributes() {
    let _guard = analysis_lock();
    let report = analyse_test_paths(vec![
        PathBuf::from("tests/fixtures/parser/raw_strings.rs"),
        PathBuf::from("tests/fixtures/parser/macros_impls.rs"),
    ]);

    assert_only_partial_context_diagnostic(&report);

    let parameter_count = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule_id == "size.parameter-count"
                && finding.file_path == "tests/fixtures/parser/macros_impls.rs"
                && finding.symbol.as_deref() == Some("process")
        })
        .expect("impl method parameter-count finding");
    assert_eq!(parameter_count.line, Some(12));
}

/// Verify that the size rule reports the first count above the configured boundary.
#[test]
pub(crate) fn parameter_count_threshold_allows_seven_and_flags_eight() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        r#"/// Probe.
pub fn six(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) -> i32 {
    a + b + c + d + e + f
}

/// Probe.
pub fn seven(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32) -> i32 {
    a + b + c + d + e + f + g
}

/// Probe.
pub fn eight(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32, h: i32) -> i32 {
    a + b + c + d + e + f + g + h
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
    let parameter_symbols: Vec<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "size.parameter-count")
        .filter_map(|finding| finding.symbol.as_deref())
        .collect();
    assert_eq!(
        parameter_symbols,
        vec!["eight"],
        "parameter-count should allow 6 and 7 params, then flag 8; findings={:?}",
        report.findings
    );
}

/// Show a syntax error to the caller while preserving checks that only need text.
#[test]
pub(crate) fn invalid_rust_reports_parse_error_and_keeps_text_rules() {
    let _guard = analysis_lock();
    let report = analyse_fixture_as_production_code("tests/fixtures/parser/invalid.rs");

    assert_eq!(
        diagnostic_types(&report),
        vec!["partial-context-rule-suppressed", "parse-error"]
    );
    let parse_error = report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.diagnostic_type == "parse-error")
        .expect("parse-error diagnostic");
    assert_eq!(parse_error.file_path.as_deref(), Some("src/invalid.rs"));

    let rule_ids: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    assert!(rule_ids.contains("sensitive-data.aws-access-key"));
    assert!(!rule_ids.contains("size.function-length"));
}

/// Writes each `(name, text)` pair under `src/` in a fresh project and analyses those files.
///
/// `files` names each file and gives its full text.
/// Returns the analysis report; panics when a file cannot be written or the analysis fails.
fn analyse_written_sources(files: &[(&str, String)]) -> AnalysisReport {
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("src")).expect("src directory");
    for (name, text) in files {
        fs::write(dir.path().join("src").join(name), text).expect("write source");
    }
    let paths = files
        .iter()
        .map(|(name, _)| PathBuf::from("src").join(name))
        .collect();
    analyse_project_paths(dir.path(), paths)
}

/// Report a Rust file whose brackets nest past the parser limit as a parse error, so syn never recurses that deep.
#[test]
pub(crate) fn bracket_nesting_past_the_limit_reports_parse_error() {
    let _guard = analysis_lock();
    let nested = format!("const X: i64 = {}1{};\n", "(".repeat(257), ")".repeat(257));
    // syn strips a first line it reads as a shebang, so the brackets after a shebang that does not lex must still count.
    let report = analyse_written_sources(&[
        ("plain.rs", nested.clone()),
        (
            "shebang.rs",
            format!("#!/usr/bin/env \"unterminated\n{nested}"),
        ),
    ]);

    let parse_errors: Vec<(&str, &str)> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.diagnostic_type == "parse-error")
        .map(|diagnostic| {
            let path = diagnostic.file_path.as_deref().unwrap_or_default();
            (path, diagnostic.message.as_str())
        })
        .collect();
    assert_eq!(
        parse_errors
            .iter()
            .map(|(path, _)| *path)
            .collect::<Vec<_>>(),
        vec!["src/plain.rs", "src/shebang.rs"],
        "{parse_errors:?}"
    );
    assert!(parse_errors
        .iter()
        .all(|(_, message)| message.contains("more than 256 levels deep")));
}

/// Operators, keywords and generics also nest, without any bracket, so a file with too many in one expression is a parse error.
///
/// A closure bar can look like an operator, and a shift like the start of generics, so both appear in each spelling that once misled the count.
/// Long code that does not nest, such as a table or a list of statements, still analyses.
#[test]
pub(crate) fn operator_nesting_past_the_limit_reports_parse_error() {
    let _guard = analysis_lock();
    let chain = |part: &str| part.repeat(20_000);
    let refused = [
        (
            "arrow.rs",
            format!("type T = {}u8{};\n", chain("A<fn() -> u8, "), chain(">")),
        ),
        (
            "attribute.rs",
            format!("fn f() {{ let _a = {}1; }}\n", chain("#[a] |x, y| a | ")),
        ),
        (
            "closure.rs",
            format!("const F: G = {}1;\n", chain("|a, b| ")),
        ),
        (
            "generic.rs",
            format!("type T = {}u8{};\n", chain("Vec<"), chain(">")),
        ),
        (
            "label.rs",
            format!("fn f() {{ let _a = {}1; }}\n", chain("break 'a |x, y| ")),
        ),
        (
            "lazy_or.rs",
            format!("fn f() {{ let _a = {}1; }}\n", chain("q || |x, y| ")),
        ),
        (
            "macro.rs",
            format!("fn f() {{ g!({}a, b); }}\n", chain("!")),
        ),
        (
            "map.rs",
            format!("type T = {}u8{};\n", chain("Map<u8, "), chain(">")),
        ),
        (
            "match.rs",
            format!("fn f() {{ {}a {} }}\n", chain("match "), chain("{}")),
        ),
        ("not.rs", format!("fn f() {{ {}a; }}\n", chain("!"))),
        (
            "qualified.rs",
            format!("type T = {}u8{};\n", chain("Vec<<"), chain(" as Tr>::Out>")),
        ),
        (
            "question.rs",
            format!("fn f() {{ let _a = {}1; }}\n", chain("a? | |x, y| ")),
        ),
        (
            "shift.rs",
            format!("fn f() {{ let _a = {}1; }}\n", chain("1 << ")),
        ),
        (
            "turbofish.rs",
            format!("fn f() {{ let _a = {}1; }}\n", chain("a::<u8> | |x, y| ")),
        ),
    ];
    let accepted = [
        (
            "closures.rs",
            format!(
                "const A: &[fn() -> u8] = &[{}];\nconst B: &[fn(u8) -> u8] = &[{}];\n",
                chain("|| N, "),
                chain("|x| x, ")
            ),
        ),
        (
            "fields.rs",
            format!(
                "struct S {{ {} }}\n",
                chain("a: Option<fn(u8, u8) -> u8>, ")
            ),
        ),
        (
            "named_shifts.rs",
            format!("const T: &[u32] = &[{}];\n", chain("B << 3, ")),
        ),
        (
            "ors.rs",
            format!("const T: &[bool] = &[{}];\n", chain("Q || Q, ")),
        ),
        (
            "patterns.rs",
            format!(
                "fn f(x: u32) -> bool {{ match x {{ 1{} => true, _ => false }} }}\n",
                " | 2..=3 | a::B".repeat(2_000)
            ),
        ),
        (
            "shifts.rs",
            format!("const T: &[u32] = &[{}];\n", chain("1 << 3, ")),
        ),
        (
            "sum.rs",
            format!("const S: u64 = 1{};\n", " + 1".repeat(2_000)),
        ),
        (
            "statements.rs",
            format!("fn f() {{ {} }}\n", chain("g(!a, -b);\n")),
        ),
        (
            "table.rs",
            format!("const T: &[(i8, bool)] = &[{}];\n", chain("(-1, !true), ")),
        ),
    ];
    let report = analyse_written_sources(&[&refused[..], &accepted[..]].concat());

    let parse_errors: Vec<(&str, &str)> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.diagnostic_type == "parse-error")
        .map(|diagnostic| {
            let path = diagnostic.file_path.as_deref().unwrap_or_default();
            (path, diagnostic.message.as_str())
        })
        .collect();
    let paths: Vec<&str> = parse_errors.iter().map(|(path, _)| *path).collect();
    let expected = refused.map(|(name, _)| format!("src/{name}"));
    assert_eq!(paths, expected, "{parse_errors:?}");
    assert!(parse_errors
        .iter()
        .all(|(_, message)| message.contains("more than 10000 operators")));
}

/// Brackets nested exactly at the limit, and generics deep enough to overflow a 2 MiB debug stack, analyse without a `parse-error`.
#[test]
pub(crate) fn deep_nesting_within_the_limit_analyses_without_parse_error() {
    let _guard = analysis_lock();
    // The function body is the first of the 256 nested braces.
    let blocks = format!("fn f() {}{}\n", "{".repeat(256), "}".repeat(256));
    let generics = format!(
        "type T = {}u8{};\n",
        "Vec<".repeat(1_000),
        ">".repeat(1_000)
    );
    let report = analyse_written_sources(&[("blocks.rs", blocks), ("generics.rs", generics)]);

    let parse_errors: Vec<&RunDiagnostic> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.diagnostic_type == "parse-error")
        .collect();
    assert!(parse_errors.is_empty(), "{parse_errors:?}");
}

/// The docs check reparses a fn body without its `//` lines, which can expose 30,000 brackets a nested block comment hid.
///
/// The run must not abort or report a `parse-error`, and still reports `docs.missing-public-doc` for the fn.
#[test]
pub(crate) fn deep_brackets_exposed_by_comment_stripping_do_not_abort_analysis() {
    let _guard = analysis_lock();
    // In the file, `// /*` opens a second comment level, so the 30,000 brackets stay inside the comment.
    let hidden = format!("{}1{}", "(".repeat(30_000), ")".repeat(30_000));
    let source = format!("pub fn f() -> i32 {{\n    /*\n    // /*\n    */\n    let _x = {hidden};\n    */\n    1\n}}\n");
    let report = analyse_written_sources(&[("commented.rs", source)]);

    let parse_errors: Vec<&RunDiagnostic> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.diagnostic_type == "parse-error")
        .collect();
    assert!(parse_errors.is_empty(), "{parse_errors:?}");
    assert!(report.findings.iter().any(|finding| {
        finding.rule_id == "docs.missing-public-doc" && finding.file_path == "src/commented.rs"
    }));
}

/// The unsafe-block check reads the lines of an attribute above the block, where a block comment can hide 30,000 brackets
/// from the file's own parse.
///
/// The run must not abort or report a `parse-error`, and still reports `security.unsafe-block` for the unexplained block.
#[test]
pub(crate) fn deep_brackets_in_a_commented_attribute_do_not_abort_analysis() {
    let _guard = analysis_lock();
    let hidden = format!("{}1{}", "(".repeat(30_000), ")".repeat(30_000));
    let source = format!(
        "pub fn f() {{\n    /*\n    #[a =\n    {hidden}\n    ]\n    */\n    unsafe {{}}\n}}\n"
    );
    let report = analyse_written_sources(&[("commented.rs", source)]);

    let parse_errors: Vec<&RunDiagnostic> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.diagnostic_type == "parse-error")
        .collect();
    assert!(parse_errors.is_empty(), "{parse_errors:?}");
    assert!(report.findings.iter().any(|finding| {
        finding.rule_id == "security.unsafe-block" && finding.file_path == "src/commented.rs"
    }));
}

/// Report which requested inputs were scannable, ignored, or unavailable.
#[test]
pub(crate) fn source_discovery_covers_ignores_text_files_and_missing_paths() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join(".git/hooks")).expect("git hooks dir");
    fs::create_dir_all(dir.path().join(".git/info")).expect("git info dir");
    fs::create_dir_all(dir.path().join(".agents/skills")).expect("agents dir");
    fs::create_dir_all(dir.path().join(".claude")).expect("claude dir");
    fs::create_dir_all(dir.path().join(".codex/hooks")).expect("codex dir");
    fs::create_dir_all(dir.path().join(".github/workflows")).expect("github dir");
    fs::create_dir_all(dir.path().join(".goat-flow")).expect("goat dir");
    fs::create_dir_all(dir.path().join("local")).expect("local dir");
    fs::create_dir_all(dir.path().join("nested")).expect("nested dir");
    fs::create_dir_all(dir.path().join("src")).expect("src dir");
    fs::create_dir_all(dir.path().join("target")).expect("target dir");
    fs::create_dir_all(dir.path().join("ignored")).expect("ignored dir");
    fs::write(
        dir.path().join(".gitignore"),
        "local/**\n.goat-flow/audit-cache.json\n",
    )
    .expect("gitignore write");
    fs::write(dir.path().join(".git/info/exclude"), "info-excluded.env\n")
        .expect("git exclude write");
    fs::write(
        dir.path().join(".git/hooks/pre-commit.sh"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "git-hook-secret-123@registry.acme.co\n"
        ),
    )
    .expect("git hook write");
    fs::write(dir.path().join("nested/.gitignore"), "secret.env\n")
        .expect("nested gitignore write");
    fs::write(dir.path().join("README.md"), "# Fixture\n").expect("readme write");
    fs::write(
        dir.path().join("info-excluded.env"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "info-excluded-secret-123@registry.acme.co\n"
        ),
    )
    .expect("info excluded write");
    fs::write(
        dir.path().join(".agents/skills/demo.md"),
        concat!(
            "# Demo\nREGISTRY_URL=https://deploy:",
            "agents-secret-123@registry.acme.co\n"
        ),
    )
    .expect("agents write");
    fs::write(
        dir.path().join(".claude/settings.json"),
        concat!(
            r#"{"REGISTRY_URL":"https://deploy:"#,
            r#"claude-secret-123@registry.acme.co"}"#
        ),
    )
    .expect("claude write");
    fs::write(
        dir.path().join(".codex/hooks/deny-dangerous.sh"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "codex-secret-123@registry.acme.co\n"
        ),
    )
    .expect("codex write");
    fs::write(
        dir.path().join(".github/workflows/ci.yml"),
        concat!(
            "env:\n  REGISTRY_URL=https://deploy:",
            "github-secret-123@registry.acme.co\n"
        ),
    )
    .expect("github write");
    fs::write(
        dir.path().join(".goat-flow/architecture.md"),
        concat!(
            "# Architecture\nREGISTRY_URL=https://deploy:",
            "goat-secret-123@registry.acme.co\n"
        ),
    )
    .expect("goat write");
    fs::write(
        dir.path().join(".goat-flow/audit-cache.json"),
        concat!(
            r#"{"REGISTRY_URL":"https://deploy:"#,
            r#"ignored-goat-secret-123@registry.acme.co"}"#
        ),
    )
    .expect("goat cache write");
    fs::write(
        dir.path().join("src/lib.rs"),
        "/// Ready.\npub fn is_ready() -> bool { true }\n",
    )
    .expect("rust write");
    fs::write(
        dir.path().join("local/secret.env"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "local-secret-123@registry.acme.co\n"
        ),
    )
    .expect("local secret write");
    fs::write(
        dir.path().join("nested/secret.env"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "nested-secret-123@registry.acme.co\n"
        ),
    )
    .expect("nested secret write");
    fs::write(
        dir.path().join("nested/visible.env"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "visible-secret-123@registry.acme.co\n"
        ),
    )
    .expect("nested visible write");
    fs::write(
        dir.path().join("target/secret.env"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "target-secret-123@registry.acme.co\n"
        ),
    )
    .expect("target secret write");
    fs::write(
        dir.path().join("ignored/secret.env"),
        concat!(
            "REGISTRY_URL=https://deploy:",
            "ignored-secret-123@registry.acme.co\n"
        ),
    )
    .expect("ignored secret write");
    write_config(dir.path(), r#"{ "paths": { "ignore": ["ignored/**"] } }"#);

    let discovery = discover_sources(
        dir.path(),
        &AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: false,
            no_baseline: true,
            ..default_test_options()
        },
        &load_config(
            dir.path(),
            &AnalysisOptions {
                paths: vec![PathBuf::from(".")],
                no_config: false,
                no_baseline: true,
                ..default_test_options()
            },
        )
        .expect("config loads"),
    );
    let discovered_paths: BTreeSet<&str> = discovery
        .files
        .iter()
        .map(|file| file.display_path.as_str())
        .collect();
    assert!(discovered_paths.contains(".agents/skills/demo.md"));
    assert!(discovered_paths.contains(".claude/settings.json"));
    assert!(discovered_paths.contains(".codex/hooks/deny-dangerous.sh"));
    assert!(discovered_paths.contains(".github/workflows/ci.yml"));
    assert!(discovered_paths.contains(".goat-flow/architecture.md"));
    assert!(discovered_paths.contains("nested/visible.env"));
    assert!(discovered_paths.contains("src/lib.rs"));
    assert!(!discovered_paths.contains(".git/hooks/pre-commit.sh"));
    assert!(!discovered_paths.contains(".goat-flow/audit-cache.json"));
    assert!(!discovered_paths.contains("info-excluded.env"));
    assert!(!discovered_paths.contains("local/secret.env"));
    assert!(!discovered_paths.contains("nested/secret.env"));
    assert!(discovered_paths.contains("target/secret.env"));
    assert!(!discovered_paths.contains("ignored/secret.env"));

    let default_scan = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: false,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");
    assert!(!default_scan
        .paths
        .ignored_paths
        .contains(&"target".to_string()));
    assert!(default_scan
        .paths
        .ignored_paths
        .contains(&"ignored".to_string()));
    assert!(default_scan.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == ".github/workflows/ci.yml"
    }));
    assert!(default_scan.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "target/secret.env"
    }));
    assert!(!default_scan.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "local/secret.env"
    }));
    assert!(!default_scan.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "info-excluded.env"
    }));
    assert!(!default_scan.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == ".git/hooks/pre-commit.sh"
    }));

    let include_ignored = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: false,
            include_ignored: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");
    assert!(include_ignored.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "local/secret.env"
    }));
    // ADR-018: config `paths.ignore` is authoritative. `--include-ignored` opts
    // into git/default ignores only and must NOT reveal config-ignored files,
    // so `ignored/**` stays excluded here even with include_ignored.
    assert!(!include_ignored.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "ignored/secret.env"
    }));
    assert!(include_ignored.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "info-excluded.env"
    }));
    assert!(include_ignored.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == "target/secret.env"
    }));
    assert!(!include_ignored.findings.iter().any(|finding| {
        finding.rule_id == "sensitive-data.url-embedded-credentials"
            && finding.file_path == ".git/hooks/pre-commit.sh"
    }));

    let text_scan = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("local/secret.env")],
            no_config: true,
            include_ignored: false,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("text scan succeeds");
    assert_has_rule(&text_scan, "sensitive-data.url-embedded-credentials");

    let missing = run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("missing.rs")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("missing path is diagnostic, not hard error");
    assert_eq!(missing.diagnostics.len(), 1);
    assert_eq!(missing.diagnostics[0].diagnostic_type, "missing-path");
}

/// Keep the configured pillar set and finding weights visible to a score reader.
#[test]
pub(crate) fn scoring_includes_all_static_pillars_and_weights_findings() {
    let clean = score_report(&[], &Config::default(), 10);
    assert_eq!(clean.composite, Some(100.0));
    assert_eq!(clean.grade.as_deref(), Some("A"));
    assert_eq!(clean.pillars.len(), SCORE_PILLARS.len());
    assert!(clean.pillars.iter().all(|pillar| pillar.findings == 0));

    let findings = vec![
        test_finding(
            "security.process-command",
            "src/a.rs",
            1,
            Severity::Error,
            Pillar::Security,
        ),
        test_finding_with_confidence(
            "dead-code.unused-private-function",
            "src/b.rs",
            1,
            TestFindingClassification {
                severity: Severity::Warning,
                pillar: Pillar::DeadCode,
                confidence: Confidence::Low,
            },
        ),
        test_finding(
            "docs.stale-todo",
            "src/b.rs",
            2,
            Severity::Advisory,
            Pillar::Documentation,
        ),
    ];
    let score = score_report(&findings, &Config::default(), 10);
    assert_eq!(score.grade.as_deref(), Some("A"));
    assert_eq!(score.top_offenders[0].file_path, "src/a.rs");
    let security = score
        .pillars
        .iter()
        .find(|pillar| pillar.pillar == Pillar::Security)
        .expect("security pillar");
    let dead_code = score
        .pillars
        .iter()
        .find(|pillar| pillar.pillar == Pillar::DeadCode)
        .expect("dead-code pillar");
    // Over ten evaluated files: security carries one high-confidence error (weight 12.0, density
    // 1.20) and dead-code one low-confidence warning (weight 2.0, density 0.20).
    assert_eq!(security.score, Some(53.85));
    assert_eq!(dead_code.score, Some(66.67));

    assert_eq!(grade(90.0), "A");
    assert_eq!(grade(80.0), "B");
    assert_eq!(grade(70.0), "C");
    assert_eq!(grade(60.0), "D");
    assert_eq!(grade(59.9), "F");
}

/// Keep text safety findings visible when the deep-scan budget rules out AST checks.
#[test]
pub(crate) fn bounded_rust_source_keeps_text_safety_and_drops_deep_analysis() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let source = concat!(
        "pub fn run() {\n",
        "    let key = \"AKIA1234567890ABCDEF\";\n",
        "    std::process::Command::new(\"sh\").spawn().unwrap();\n",
        "}\n",
    );
    fs::write(dir.path().join("large.rs"), source).expect("Rust fixture write");
    let options = AnalysisOptions {
        paths: vec![PathBuf::from("large.rs")],
        no_config: true,
        no_baseline: true,
        ..default_test_options()
    };
    let mut config = Config::default();
    config.rule_settings.insert(
        "security.process-command".to_string(),
        RuleSetting {
            enabled: Some(true),
            ..RuleSetting::default()
        },
    );
    config.deep_scan_budget = DeepScanBudget {
        enabled: true,
        max_lines: 1,
        max_bytes: usize::MAX,
        override_state: "cli",
    };
    config.rule_settings.insert(
        "size.file-length".to_string(),
        RuleSetting {
            threshold: Some(1.0),
            ..RuleSetting::default()
        },
    );

    let report = run_analysis_in_project(dir.path(), &options, &config)
        .expect("bounded Rust analysis succeeds");
    let diagnostic = report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.diagnostic_type == "bounded-deep-scan")
        .expect("bounded deep scan is visible");

    assert_eq!(report.paths.analysed_files, 1);
    assert_eq!(diagnostic.invalidates_run, Some(false));
    assert!(!diagnostic.is_failure());
    assert!(diagnostic.message.contains("path=large.rs"));
    assert!(diagnostic
        .message
        .contains(&format!("lines={}", source.lines().count())));
    assert!(diagnostic
        .message
        .contains(&format!("bytes={}", source.len())));
    assert!(diagnostic.message.contains("maxLines=1"));
    assert!(diagnostic
        .message
        .contains(&format!("maxBytes={}", usize::MAX)));
    assert!(diagnostic.message.contains("override=cli"));
    assert_has_rule(&report, "size.file-length");
    assert_has_rule(&report, "sensitive-data.aws-access-key");
    assert_missing_rule(&report, "security.process-command");
}

/// Exercise the line and byte boundaries, including what a caller gets when the limit is off.
#[test]
pub(crate) fn deep_scan_budget_honours_both_boundaries_disable_and_source_classification() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let rust_source = concat!(
        "pub fn run() {\n",
        "    std::process::Command::new(\"sh\").spawn().unwrap();\n",
        "}\n",
    );
    fs::write(dir.path().join("boundary.rs"), rust_source).expect("Rust fixture write");
    fs::write(
        dir.path().join("oversized.env"),
        "LEAKED=AKIA1234567890ABCDEF\nSECOND=value\n",
    )
    .expect("text fixture write");
    let rust_options = AnalysisOptions {
        paths: vec![PathBuf::from("boundary.rs")],
        no_config: true,
        no_baseline: true,
        ..default_test_options()
    };

    let mut equal = Config::default();
    equal.rule_settings.insert(
        "security.process-command".to_string(),
        RuleSetting {
            enabled: Some(true),
            ..RuleSetting::default()
        },
    );
    equal.deep_scan_budget = DeepScanBudget {
        enabled: true,
        max_lines: rust_source.lines().count(),
        max_bytes: rust_source.len(),
        override_state: "config",
    };
    let equal_report = run_analysis_in_project(dir.path(), &rust_options, &equal)
        .expect("equal bounds remain deep-scanned");
    assert!(!diagnostic_types(&equal_report).contains(&"bounded-deep-scan"));
    assert_has_rule(&equal_report, "security.process-command");

    let mut byte_only = equal.clone();
    byte_only.deep_scan_budget.max_lines = usize::MAX;
    byte_only.deep_scan_budget.max_bytes = rust_source.len() - 1;
    let byte_report = run_analysis_in_project(dir.path(), &rust_options, &byte_only)
        .expect("byte-only overflow degrades");
    assert!(diagnostic_types(&byte_report).contains(&"bounded-deep-scan"));

    let mut disabled = byte_only.clone();
    disabled.deep_scan_budget.enabled = false;
    disabled.deep_scan_budget.override_state = "cli";
    let disabled_report = run_analysis_in_project(dir.path(), &rust_options, &disabled)
        .expect("disabled budget restores deep scan");
    assert!(!diagnostic_types(&disabled_report).contains(&"bounded-deep-scan"));
    assert_has_rule(&disabled_report, "security.process-command");

    let text_options = AnalysisOptions {
        paths: vec![PathBuf::from("oversized.env")],
        ..rust_options
    };
    let mut tiny = Config::default();
    tiny.deep_scan_budget = DeepScanBudget {
        enabled: true,
        max_lines: 1,
        max_bytes: 1,
        override_state: "cli",
    };
    let text_report = run_analysis_in_project(dir.path(), &text_options, &tiny)
        .expect("oversized non-code text remains fully scanned");
    assert_eq!(text_report.paths.analysed_files, 1);
    assert!(!diagnostic_types(&text_report).contains(&"bounded-deep-scan"));
    assert_has_rule(&text_report, "sensitive-data.aws-access-key");
}
