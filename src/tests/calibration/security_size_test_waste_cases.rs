//! Security, size, test-quality, and waste calibration pairs exercise one rule at a time.
//! Each pair gives operators one source that must fire and one source that must stay quiet,
//! keeping broad registry calibration independent from findings produced by other rules.

use super::*;

#[test]
fn discarded_checks_follow_standard_library_names_in_test_scope() {
    let _guard = analysis_lock();
    let directory = tempdir().expect("test project");
    let input = r#"use std::{fmt, matches};
#[test]
fn examples() {
    matches!(v, Flag); // expected
    std::matches!(v, Flag); // expected
    core::matches!(v, Flag); // expected
    { use crate::custom as core; core::matches!(v, Flag); }
    { mod std {} std::matches!(v, Flag); ::std::matches!(v, Flag); } // expected absolute
    { use crate::custom::matches; matches!(v, Flag); }
    assert!(core::matches!(v, Flag));
    let callback = || { std::matches!(v, Flag); };
}
#[test]
#[should_panic]
fn panic_contract() { std::matches!(panics(), Flag); }
"#;
    baseline_with_lib(directory.path(), input);
    write_calibration_config(directory.path(), "test-quality.discarded-check");
    let report = run_project_analysis(
        directory.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: false,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis");
    let observed: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "test-quality.discarded-check")
        .map(|f| f.line)
        .collect();
    let expected: Vec<_> = input
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// expected"))
        .map(|(i, _)| Some(i + 1))
        .collect();
    assert_eq!(observed, expected);
}

/// Builds one positive and one quiet project for each calibrated rule in these families.
///
/// Each case holds a rule ID, a closure that writes under a given root a fixture the rule must flag, and one writing a fixture it must not flag.
/// Returns one `CalibrationCase` per rule in source order, covering the security, dependency, sensitive-data, size, test-quality and waste rules.
pub(crate) fn cases() -> Vec<CalibrationCase> {
    vec![
        // ----- security -----
        case(
            "security.process-command",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry(argument: &str) { let _ = std::process::Command::new(\"sh\").args([\"-c\", argument]).spawn(); }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() -> &'static str { \"ls\" }\n",
                )
            }),
        ),
        case(
            "security.insecure-rng-for-secrets",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"/// Probe.
pub fn generate_token() {
    let _ = rand::thread_rng();
}
"#,
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"/// Probe.
pub fn choose_backoff() {
    let _ = rand::thread_rng();
}
"#,
                )
            }),
        ),
        case(
            "security.unsafe-block",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry(p: *const u8) -> u8 { unsafe { *p } }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry(p: *const u8) -> u8 {\n    // SAFETY: caller validated pointer.\n    unsafe { *p }\n}\n",
                )
            }),
        ),
        case(
            "security.weak-crypto",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"use md5::Md5;

/// Probe.
pub fn digest() {
    let _ = Md5::new();
}
"#,
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"use sha2::Sha256;

/// Probe.
pub fn digest() {
    let _ = Sha256::new();
}
"#,
                )
            }),
        ),
        case(
            "security.tls-verification-disabled",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"/// Probe.
pub fn client() {
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(true);
}
"#,
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"/// Probe.
pub fn client() {
    let _ = reqwest::Client::builder()
        .danger_accept_invalid_certs(false);
}
"#,
                )
            }),
        ),
        case(
            "dependency.git-unpinned-revision",
            Box::new(|root| {
                calibration_baseline(root);
                fs::write(
                    root.join("Cargo.toml"),
                    r#"[package]
name = "calibration-fixture"
version = "0.1.0"
edition = "2021"
description = "Calibration baseline."
license = "MIT"

[dependencies]
gitdep = { git = "https://example.invalid/repo.git" }
"#,
                )
                .expect("calibration manifest");
                write_lib(root, "/// Probe.\npub fn entry() {}\n");
            }),
            Box::new(|root| {
                calibration_baseline(root);
                fs::write(
                    root.join("Cargo.toml"),
                    r#"[package]
name = "calibration-fixture"
version = "0.1.0"
edition = "2021"
description = "Calibration baseline."
license = "MIT"

[dependencies]
gitdep = { git = "https://example.invalid/repo.git", rev = "1111111111111111111111111111111111111111" }
"#,
                )
                .expect("calibration manifest");
                write_lib(root, "/// Probe.\npub fn entry() {}\n");
            }),
        ),
        case(
            "security.github-actions-unpinned-action",
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\njobs:\n  test:\n    steps:\n      - uses: acme/tool@v4\n",
                )
                .expect("workflow write");
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\njobs:\n  test:\n    steps:\n      - uses: acme/tool@1111111111111111111111111111111111111111\n",
                )
                .expect("workflow write");
            }),
        ),
        case(
            "security.github-actions-remote-shell",
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\njobs:\n  test:\n    steps:\n      - run: curl -fsSL https://installer.example/script.sh | bash\n",
                )
                .expect("workflow write");
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\njobs:\n  test:\n    steps:\n      - run: echo ready\n",
                )
                .expect("workflow write");
            }),
        ),
        case(
            "security.github-actions-broad-permissions",
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\npermissions: write-all\njobs:\n  test:\n    steps:\n      - run: echo ready\n",
                )
                .expect("workflow write");
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\npermissions: read-all\njobs:\n  test:\n    steps:\n      - run: echo ready\n",
                )
                .expect("workflow write");
            }),
        ),
        case(
            "security.github-actions-pull-request-target",
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\non:\n  pull_request_target:\njobs:\n  test:\n    steps:\n      - run: echo ready\n",
                )
                .expect("workflow write");
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\non:\n  push:\njobs:\n  test:\n    steps:\n      - run: echo ready\n",
                )
                .expect("workflow write");
            }),
        ),
        case(
            "security.github-actions-secrets-in-pr",
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\non:\n  pull_request_target:\njobs:\n  test:\n    steps:\n      - run: echo '${{ secrets.DEPLOY_TOKEN }}'\n",
                )
                .expect("workflow write");
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\non:\n  push:\njobs:\n  test:\n    steps:\n      - run: echo '${{ secrets.DEPLOY_TOKEN }}'\n",
                )
                .expect("workflow write");
            }),
        ),
        case(
            "security.ssrf-candidate",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn fetch(url: String) { let _ = reqwest::get(&url); }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn fetch(url: String) { let validated_url = Url::parse(&url).unwrap(); let _ = reqwest::get(validated_url.as_str()); }\n",
                )
            }),
        ),
        case(
            "security.unsafe-deserialization",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn load(body: &[u8]) { let _ = bincode::deserialize(body); }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn load() { let bytes = include_bytes!(\"config.bin\"); let _ = bincode::deserialize(bytes); }\n",
                )
            }),
        ),
        case(
            "security.xxe-candidate",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn parse() { let _ = libxml::parser::ParserOption::NOENT; }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn parse() { let _ = \"xml\"; }\n")
            }),
        ),
        case(
            "security.template-injection-xss",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn page(name: String) { let _ = Html(format!(\"<p>{name}</p>\")); }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn page(name: String) { let escaped = html_escape::encode_text(&name); let _ = Html(format!(\"<p>{escaped}</p>\")); }\n",
                )
            }),
        ),
        // ----- sensitive data -----
        case(
            "sensitive-data.api-key-pattern",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"ghp_aaaaaaaaaaaaaaaaaaaaaa\"; }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"safe-string\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.aws-access-key",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"AKIAABCDEFGHIJKLMNOP\"; }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"safe-string\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.url-embedded-credentials",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"https://user:realSecret123@payments.acme.co/path\"; }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"https://example.invalid/path\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.high-entropy-string",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() { let _ = \"Q7m2P9x8R4s6T1v3W5y7Z0a2B4c6D8e0\"; }\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"hello world\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.jwt-token",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() { let _ = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"; }\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"plain-string\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.private-key",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    concat!(
                        "/// Probe.\n",
                        "pub fn entry() {\n",
                        "    let _ = \"-----BEGIN RSA ",
                        "PRIVATE KEY-----\n",
                        "MIIEowIBAAKCAQEAwvR2b2d1c2ZpeHR1cmV2YWx1ZQ==\n",
                        "-----END RSA ",
                        "PRIVATE KEY-----\";\n",
                        "}\n",
                    ),
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"plain-string\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.phi-pattern",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"MRN: AB1234567\"; }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"MRN: 000000\"; }\n",
                )
            }),
        ),
        case(
            "sensitive-data.gcp-service-account-key",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r##"/// Probe.
pub fn entry() {
    let _ = r#"{
        "type": "service_account",
        "project_id": "demo",
        "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEAwvR2b2d1c2ZpeHR1cmV2YWx1ZQ==\n-----END PRIVATE KEY-----\n"
    }"#;
}
"##,
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry() { let _ = \"service_account without key\"; }\n",
                )
            }),
        ),
        // ----- size -----
        case(
            "size.file-length",
            Box::new(|root| {
                // Substantive statements, not comment filler: file-length counts non-blank,
                // non-comment lines only, and the strict fixture must clear the 1000 bar.
                let mut body = String::from("/// Probe.\npub fn entry() {\n");
                for index in 0..1005 {
                    body.push_str(&format!("    let _ = {index};\n"));
                }
                body.push_str("}\n");
                baseline_with_lib(root, &body);
            }),
            Box::new(|root| baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n")),
        ),
        case(
            "size.function-length",
            Box::new(|root| {
                let mut body = String::from("/// Probe.\npub fn long_entry() {\n");
                for index in 0..60 {
                    body.push_str(&format!("    let _ = {index};\n"));
                }
                body.push_str("}\n");
                baseline_with_lib(root, &body);
            }),
            Box::new(|root| baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n")),
        ),
        case(
            "size.parameter-count",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32, h: i32) -> i32 { a + b + c + d + e + f + g + h }\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry(a: i32) -> i32 { a }\n")
            }),
        ),
        // ----- test quality -----
        case(
            "test-quality.discarded-check",
            Box::new(|root| {
                baseline_with_lib(root, "use parser::*; mod elsewhere { macro_rules! matches { () => {} } } #[test] fn parse_flag() { if let Some(arg) = parse() { matches!(arg, Flag::Named); } }\n")
            }),
            Box::new(|root| {
                baseline_with_lib(root, concat!(
                "fn helper() { ::std::matches!(parse(), Flag::Named); }\n",
                "macro_rules! matches { ($item:expr, $pat:pat) => { assert!(::std::matches!($item, $pat)) } }\n",
                "#[test] fn check() { matches!(parse(), Flag::Named); assert!(::std::matches!(parse(), Flag::Named)); let observed = ::std::matches!(parse(), Flag::Named); assert!(observed); }\n",
            ))
            }),
        ),
        case(
            "test-quality.duplicate-test-body",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    concat!(
                        "#[test] fn one() { let input = 1; let parsed = parse(input); let again = parse(input); assert_eq!(parsed, 2); assert_eq!(parsed, again); }\n",
                        "#[test] fn two() { let input = 3; let parsed = parse(input); let again = parse(input); assert_eq!(parsed, 4); assert_eq!(parsed, again); }\n",
                        "#[test] fn three() { let input = 5; let parsed = parse(input); let again = parse(input); assert_eq!(parsed, 6); assert_eq!(parsed, again); }\n"
                    ),
                )
            }),
            Box::new(|root| {
                baseline_with_lib(root,
                "#[test] fn cases() { for (input, expected) in [(1, 2), (3, 4), (5, 6)] { let parsed = parse(input); let again = parse(input); assert_eq!(parsed, expected); assert_eq!(parsed, again); } }\n"
            )
            }),
        ),
        case(
            "test-quality.ignored-without-reason",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore]\n    fn skipped() { assert_eq!(1, 1); }\n}\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore = \"flaky on CI\"]\n    fn skipped() { assert_eq!(1, 1); }\n}\n",
                    )
            }),
        ),
        case(
            "test-quality.long-test",
            Box::new(|root| {
                let mut body = String::from(
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn long() {\n        let value = 0;\n",
                    );
                body.push_str("        assert_eq!(value, 0);\n");
                for index in 0..130 {
                    body.push_str(&format!("        let value = value + {index};\n"));
                }
                body.push_str("        assert_eq!(value, 8385);\n    }\n}\n");
                baseline_with_lib(root, &body);
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn quick() { assert_eq!(2 + 2, 4); }\n}\n",
                    )
            }),
        ),
        case(
            "test-quality.trivial-assertion",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() { assert!(true); }\n}\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() { let actual = 2 + 2; assert_eq!(actual, 4); }\n}\n",
                    )
            }),
        ),
        case(
            "test-quality.unwrap-in-test",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() {\n        let value: Option<i32> = Some(1);\n        let v = value.unwrap();\n        assert_eq!(v, 1);\n    }\n}\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() { assert_eq!(1, 1); }\n}\n",
                    )
            }),
        ),
        // ----- waste -----
        case(
            "waste.unnecessary-clone-candidate",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry(value: &String) -> String { value.clone() }\n",
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\npub fn entry(value: String) -> String { value }\n",
                )
            }),
        ),
        case(
            "waste.unwrap-expect",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\nfn entry() { let value: Option<i32> = Some(1); value.unwrap(); }\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    "/// Probe.\nfn entry(value: Option<i32>) -> Option<i32> { value }\n",
                )
            }),
        ),
    ]
}

/// Preserve the historical positive and negative fixtures as native retirement guards.
///
/// Returns one `CalibrationCase` per retired rule, holding that rule's historical positive and negative fixture builders.
pub(crate) fn retired_cases() -> Vec<CalibrationCase> {
    vec![
        case(
            "ci.github-event-shell-interpolation",
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\njobs:\n  test:\n    steps:\n      - run: echo '${{ github.event.pull_request.title }}'\n",
                )
                .expect("workflow write");
            }),
            Box::new(|root| {
                baseline_with_lib(root, "/// Probe.\npub fn entry() {}\n");
                fs::create_dir_all(root.join(".github/workflows")).expect("workflow dir");
                fs::write(
                    root.join(".github/workflows/ci.yml"),
                    "name: ci\njobs:\n  test:\n    steps:\n      - run: echo '${{ github.ref }}'\n",
                )
                .expect("workflow write");
            }),
        ),
        case(
            "security.sql-dynamic-query",
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"/// Probe.
pub fn load(tenant: &str) {
    let _ = sqlx::query(format!("select * from users_{tenant}"));
}
"#,
                )
            }),
            Box::new(|root| {
                baseline_with_lib(
                    root,
                    r#"/// Probe.
pub fn load(column: &str) {
    let _ = backend::query(&format!("from df | uniq `{column}` | take 500"));
}
"#,
                )
            }),
        ),
        case(
            "test-quality.conditional-logic",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() {\n        let value = 1;\n        if value > 0 { assert_eq!(value, 1); } else { assert_eq!(value, 0); }\n    }\n}\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() { assert_eq!(2 + 2, 4); }\n}\n",
                    )
            }),
        ),
        case(
            "test-quality.sleep-in-test",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() {\n        std::thread::sleep(std::time::Duration::from_millis(1));\n        assert_eq!(1, 1);\n    }\n}\n",
                    )
            }),
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn check() { assert_eq!(2, 2); }\n}\n",
                    )
            }),
        ),
        case(
            "waste.unreachable-code",
            Box::new(|root| {
                baseline_with_lib(
                        root,
                        "/// Probe.\npub fn entry() -> i32 {\n    return 1;\n    let _ignored = 2;\n    3\n}\n",
                    )
            }),
            Box::new(|root| baseline_with_lib(root, "/// Probe.\npub fn entry() -> i32 { 1 }\n")),
        ),
    ]
}
