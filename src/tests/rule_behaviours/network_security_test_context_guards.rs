//! Test-context policy guards for executable network and security behavior.
//!
//! Temporary production, test, and fixture sources model paths a CLI user scans.
//! Real CI risks remain visible while semantic negatives stay quiet.

use super::*;

const NETWORK_SECURITY_RULES: [&str; 5] = [
    "security.hardcoded-bind-all-interfaces",
    "security.ssrf-candidate",
    "security.unsafe-deserialization",
    "security.xxe-candidate",
    "security.template-injection-xss",
];

const EXECUTABLE_RISK_SOURCE: &str = concat!(
    "/// Return the listener address used by this executable probe.\n",
    "pub fn bind_listener() -> &'static str { \"0.0.0.",
    "0:8080\" }\n",
    "/// Fetch a caller-provided URL.\n",
    "pub fn fetch_url(url: String) { let _ = reqwest::get(&url); }\n",
    "/// Decode caller-provided bytes.\n",
    "pub fn decode_payload(body: &[u8]) { let _ = bincode::deserialize(body); }\n",
    "/// Enable external XML entity resolution.\n",
    "pub fn parse_xml() { let _ = libxml::parser::ParserOption::NOENT; }\n",
    "/// Render caller-provided text into HTML.\n",
    "pub fn render_page(name: String) { let _ = Html(format!(\"<p>{name}</p>\")); }\n",
);

const SEMANTIC_NEGATIVE_SOURCE: &str = concat!(
    "/// Return a loopback-only listener address.\n",
    "pub fn bind_listener() -> &'static str { \"127.0.0.1:8080\" }\n",
    "/// Fetch a URL only after parsing and validating it.\n",
    "pub fn fetch_url(url: String) {\n",
    "    let validated_url = Url::parse(&url).unwrap();\n",
    "    let _ = reqwest::get(validated_url.as_str());\n",
    "}\n",
    "/// Decode an intentional YAML configuration document.\n",
    "pub fn load_yaml_config(body: &str) { let _ = serde_yaml::from_str(body); }\n",
    "/// Keep external XML entity resolution disabled.\n",
    "pub fn parse_xml() { let _ = libxml::parser::ParserOption::RECOVER; }\n",
    "/// Escape caller-provided text before rendering HTML.\n",
    "pub fn render_page(name: String) {\n",
    "    let escaped = html_escape::encode_text(&name);\n",
    "    let _ = Html(format!(\"<p>{escaped}</p>\"));\n",
    "}\n",
);

/// Write one analyzer input at the production, test, or fixture path under review.
///
/// `root` is the project directory, `relative_path` is joined onto it to place the file, and `source` is the text written there.
/// Creates missing parent directories first and panics if the path has no parent or either filesystem call fails.
/// Returns unit.
fn write_policy_source(root: &Path, relative_path: &str, source: &str) {
    let source_path = root.join(relative_path);
    let parent = source_path
        .parent()
        .expect("policy source path has a parent directory");
    fs::create_dir_all(parent).expect("policy source directory");
    fs::write(source_path, source).expect("policy source write");
}

/// Return sorted finding paths for one rule so path-policy failures are explicit.
///
/// `report` is the analysed report and `rule_id` selects the rule whose findings are kept.
/// Returns the borrowed file path of each matching finding, sorted, with duplicates kept; empty when none match.
fn finding_paths_for_rule<'a>(report: &'a AnalysisReport, rule_id: &str) -> Vec<&'a str> {
    // Only the selected detector contributes paths to the policy assertion the user reviews.
    let mut finding_paths: Vec<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == rule_id)
        .map(|finding| finding.file_path.as_str())
        .collect();
    finding_paths.sort_unstable();
    finding_paths
}

/// Deserialization sinks called with a turbofish, such as `serde_yaml::from_str::<Config>(body)`, report like the bare call.
///
/// These sinks often cannot infer their type parameter, so the turbofish spelling is the most common form of the pattern.
#[test]
pub(crate) fn unsafe_deserialization_reports_turbofish_sinks() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        concat!(
            "/// Decode caller-provided bytes with an annotated type.\n",
            "pub fn decode_payload(body: &[u8]) { let _ = bincode::deserialize::<String>(body); }\n",
            // Deliberately not named `*config*` or `*yaml*`: `yaml_config_parse_is_intentional`
            // exempts those, and this guard is about the turbofish, not that exemption.
            "/// Parse caller-provided YAML with an annotated type.\n",
            "pub fn parse_manifest(body: &str) { let _ = serde_yaml::from_str::<Vec<String>>(body); }\n",
        ),
    );
    enable_builtin_rule(dir.path(), "security.unsafe-deserialization");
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
    let sinks: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "security.unsafe-deserialization")
        .collect();
    assert_eq!(
        sinks.len(),
        2,
        "both turbofish deserialization sinks must be reported; findings={sinks:?}"
    );
}

/// Prove executable risks stay visible in production code, are skipped and counted in test and fixture code, and
/// semantic negatives stay quiet.
#[test]
pub(crate) fn network_security_test_context_policy_matrix() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), EXECUTABLE_RISK_SOURCE);
    write_policy_source(
        dir.path(),
        "tests/network_security_matrix.rs",
        EXECUTABLE_RISK_SOURCE,
    );
    write_policy_source(
        dir.path(),
        "fixtures/network_security_matrix.rs",
        EXECUTABLE_RISK_SOURCE,
    );
    write_policy_source(
        dir.path(),
        "tests/network_security_safe.rs",
        SEMANTIC_NEGATIVE_SOURCE,
    );
    write_policy_source(
        dir.path(),
        "fixtures/network_security_data.txt",
        EXECUTABLE_RISK_SOURCE,
    );

    // Keep all opt-in detectors active while testing the shared path policy.
    write_config(
        dir.path(),
        "rules:\n  security.ssrf-candidate:\n    enabled: true\n  security.unsafe-deserialization:\n    enabled: true\n  security.hardcoded-bind-all-interfaces:\n    enabled: true\n",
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
    // Security rules skip test, fixture and example paths and count each skip (FAMILY-CONTRACT.md section 13a).
    let expected_paths = vec!["src/lib.rs"];
    let registry = crate::rules::builtin_registry();

    // Every detector must expose the executable risk in production and count it, not report it, in tests and Rust fixtures.
    for rule_id in NETWORK_SECURITY_RULES {
        let skipped_paths: BTreeSet<&str> = report
            .suppressions
            .iter()
            .filter(|row| row.config_key == "builtInTestPath" && row.rule == rule_id)
            .map(|row| row.paths[0].as_str())
            .collect();
        assert_eq!(
            skipped_paths,
            BTreeSet::from([
                "fixtures/network_security_matrix.rs",
                "tests/network_security_matrix.rs"
            ]),
            "{rule_id} must count its skipped test and fixture findings"
        );
        let rule_findings: Vec<(&str, Option<usize>, Option<&str>)> = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == rule_id)
            .map(|finding| {
                (
                    finding.file_path.as_str(),
                    finding.line,
                    finding.symbol.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            finding_paths_for_rule(&report, rule_id),
            expected_paths,
            "{rule_id} must retain executable findings without treating data-only fixtures as Rust; findings={rule_findings:?}"
        );
        assert!(
            rule_findings
                .iter()
                .all(|(_, _, symbol)| *symbol != Some("_")),
            "{rule_id} must report the risky input rather than Rust's discard target"
        );
        let definition = registry
            .get(rule_id)
            .expect("network security rule metadata");
        assert!(
            !definition.description.contains("test"),
            "{rule_id} must not claim test source stays in scope, since the test-path class skips it"
        );
        assert!(
            !definition.false_positive_shapes.is_empty(),
            "{rule_id} must provide a specific mitigation for intentional test behavior"
        );
    }
}

/// A scanned handler may print a finite enum in HTML without printing request text.
/// Keep warnings when the same handler shape can carry a payload or another dynamic value.
#[test]
pub(crate) fn template_html_distinguishes_derived_unit_enum_from_dynamic_output() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    let source = r##"
use axum::response::Html;
#[derive(Debug)]
enum Version { V1, V2 }
#[derive(Debug)]
enum PayloadVersion { V1(String), V2 }
#[derive(Debug)]
enum RecordVersion { V1 { text: String }, V2 }
#[derive(Debug)]
enum CustomVersion { V1, V2 }
impl std::fmt::Display for CustomVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&std::env::var("CUSTOM_VERSION").unwrap_or_default())
    }
}

#[derive(Debug)]
enum CustomDebugVersion { V1, V2 }
#[cfg(feature = "custom-debug")]
impl std::fmt::Debug for CustomDebugVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("custom")
    }
}
#[derive(Debug)]
struct UnknownVersion(String);

fn render_version(version: Version) -> Html<String> { Html(format!("version {version:?}")) }
fn render_raw_version(version: Version) -> Html<String> { Html(format!(r#"version {version:?}"#)) }
fn render_payload(payload: PayloadVersion) -> Html<String> { Html(format!("payload {payload:?}")) }
fn render_record(record: RecordVersion) -> Html<String> { Html(format!("record {record:?}")) }
fn render_custom(custom: CustomVersion) -> Html<String> { Html(format!("custom {custom}")) }
fn render_custom_debug(custom_debug: CustomDebugVersion) -> Html<String> { Html(format!("custom debug {custom_debug:?}")) }
fn render_unknown(unknown: UnknownVersion) -> Html<String> { Html(format!("unknown {unknown:?}")) }
fn render_mixed(version: Version, user: String) -> Html<String> { Html(format!("mixed {version:?} {user}")) }
fn render_explicit(version: Version) -> Html<String> { Html(format!("explicit {:?}", version)) }
fn render_indexed(version: Version) -> Html<String> { Html(format!("indexed {0:?}", version)) }
"##;
    baseline_with_lib(dir.path(), source);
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
    let reported_lines: Vec<usize> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "security.template-injection-xss")
        .filter_map(|finding| finding.line)
        .collect();
    let expected_reported_functions = [
        "render_payload",
        "render_record",
        "render_custom",
        "render_custom_debug",
        "render_unknown",
        "render_mixed",
    ];
    // Each unsafe neighbor has a separate line, so a missing warning points to its user-visible handler.
    for function_name in expected_reported_functions {
        let function_line = source
            .lines()
            .position(|line| line.contains(&format!("fn {function_name}(")))
            .expect("handler in source")
            + 1;
        assert!(
            reported_lines.contains(&function_line),
            "{function_name} must remain reportable; lines={reported_lines:?}"
        );
    }
    // The unit-only handlers are the precise false-positive cases a user sees in the report.
    for function_name in [
        "render_version",
        "render_raw_version",
        "render_explicit",
        "render_indexed",
    ] {
        let function_line = source
            .lines()
            .position(|line| line.contains(&format!("fn {function_name}(")))
            .expect("handler in source")
            + 1;
        assert!(
            !reported_lines.contains(&function_line),
            "{function_name} prints only a finite enum; lines={reported_lines:?}"
        );
    }
}

/// A scanned project can declare another module that changes how its enum is printed.
/// Keep the HTML warning until the formatter's behavior is proven from that source.
#[test]
pub(crate) fn template_html_keeps_external_formatter_module_reportable() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(
        dir.path(),
        concat!(
            "use axum::response::Html;\n",
            "mod formatter;\n",
            "#[derive(Debug)] enum Version { V1 }\n",
            "fn render_version(version: Version) -> Html<String> { Html(format!(\"{version:?}\")) }\n",
        ),
    );
    write_policy_source(
        dir.path(),
        "src/formatter.rs",
        "#[cfg(feature = \"custom-debug\")] impl std::fmt::Debug for super::Version { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(\"dynamic\") } }\n",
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
    assert!(
        report.findings.iter().any(|finding| {
            finding.rule_id == "security.template-injection-xss"
                && finding.file_path == "src/lib.rs"
                && finding.line == Some(4)
        }),
        "an uninspected external formatter must keep the HTML warning"
    );
}

const BIND_LITERAL_CONTEXT_CASES: &[(&str, &str, &[&str])] = &[
    (
        "quic-client",
        r#"fn probe(local_addr: Option<IpAddr>) { let socket_addr = match local_addr { Some(ip) => SocketAddr::new(ip, 0), None => "[::]:0".parse::<SocketAddr>().unwrap() }; let _ = Endpoint::client(socket_addr); }"#,
        &[],
    ),
    (
        "tls-client",
        r#"fn probe(config: ClientConfig, port: u16) { let server_name = "0.0.0.0".try_into().unwrap(); let _ = Arc::new(config).connect(server_name); let _ = TcpStream::connect(format!("[::]:{port}")); }"#,
        &[],
    ),
    (
        "cidr-comparison",
        r#"fn probe(ranges: Vec<Range>) { let _ = ranges.iter().any(|r| r.cidr_ip() == Some("0.0.0.0/0")); }"#,
        &[],
    ),
    (
        "unicode-same-line-listener",
        r#"fn probe(body: String) { let label = "λ"; assert!(body.starts_with("0.0.0.0:1337")); let _ = TcpListener::bind("[::]:9090"); }"#,
        &["[::]"],
    ),
    (
        "client-and-listener",
        r#"fn probe() { let addr = "0.0.0.0:8080".parse().unwrap(); let _ = Endpoint::client(addr); let _ = TcpListener::bind(addr); }"#,
        &["0.0.0.0"],
    ),
    (
        "opaque-macro-use",
        r#"fn probe() { let addr = "0.0.0.0:8080".parse().unwrap(); let _ = Endpoint::client(addr); bind_address!(addr); }"#,
        &["0.0.0.0"],
    ),
    (
        "nested-shadow",
        r#"fn probe() { let addr = "0.0.0.0:8080".parse().unwrap(); { let addr = "127.0.0.1:0".parse().unwrap(); let _ = Endpoint::client(addr); } let _ = TcpListener::bind(addr); }"#,
        &["0.0.0.0"],
    ),
    (
        "parenthesized-binding",
        r#"fn probe() { let (addr) = "0.0.0.0:8080".parse().unwrap(); let _ = Endpoint::client(addr); }"#,
        &["0.0.0.0"],
    ),
    (
        "mutable-binding",
        r#"fn probe() { let mut addr = "0.0.0.0:8080".parse().unwrap(); let _ = Endpoint::client(addr); }"#,
        &["0.0.0.0"],
    ),
];

/// Keep proven client/comparison literals quiet while preserving listener and unknown uses.
#[test]
pub(crate) fn bind_all_interfaces_preserves_listeners_and_excludes_non_listener_literals() {
    let _guard = analysis_lock();

    for (name, source, expected) in BIND_LITERAL_CONTEXT_CASES {
        let dir = tempdir().expect("bind-context fixture");
        baseline_with_lib(dir.path(), source);
        enable_builtin_rule(dir.path(), "security.hardcoded-bind-all-interfaces");
        let report = run_project_analysis(
            dir.path(),
            AnalysisOptions {
                no_config: false,
                ..default_test_options()
            },
        )
        .expect("bind-context analysis");
        let addresses: Vec<&str> = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "security.hardcoded-bind-all-interfaces")
            .map(|finding| finding.metadata["address"].as_str().expect("bind address"))
            .collect();
        assert_eq!(&addresses, expected, "{name}");
    }
}

/// Every port reads the same test-file names (FAMILY-CONTRACT.md section 13a), including the `.mts` and `.cts` scripts gruff-ts analyses.
#[test]
fn built_in_test_file_names_match_the_family_list() {
    for (path, expected) in [
        ("web/login.spec.mts", true),
        ("web/keys.test.cts", true),
        ("src/keys_test.go", true),
        ("web/login.mts", false),
        ("web/login.spec.vue", false),
    ] {
        assert_eq!(
            crate::analysis::is_built_in_test_path(path),
            expected,
            "{path}"
        );
    }
}

mod trigger_words {
    //! A single call per function keeps an unrelated trigger from hiding a missing one.
    //! TLS and process checks filter whole files, so each of those cases gets a separate source.

    use super::*;

    /// Check that each expression by itself still reaches its rule and reports on the call line.
    /// The expected findings come from the original detectors, independent of the trigger lists.
    #[track_caller]
    fn reports(rule: &str, expressions: &[&str]) {
        let _guard = analysis_lock();
        let dir = tempdir().expect("temporary project");
        let mut source = String::new();
        for (index, expression) in expressions.iter().enumerate() {
            source.push_str(&format!(
                "pub fn check_{index}(url: &str, body: &[u8], name: String) {{\n    {expression};\n}}\n"
            ));
        }
        baseline_with_lib(dir.path(), &source);
        enable_builtin_rule(dir.path(), rule);
        let report = run_project_analysis(dir.path(), default_test_options()).expect("analysis");
        let lines: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == rule)
            .map(|finding| finding.line.expect("call line"))
            .collect();
        let expected: Vec<_> = (0..expressions.len()).map(|index| index * 3 + 2).collect();
        assert_eq!(lines, expected, "{rule} in {source}");
    }

    #[test]
    fn request_calls_reach_the_url_check() {
        reports(
            "security.ssrf-candidate",
            &[
                "reqwest::get(url)",
                "client.get(url)",
                "http_client.post(url)",
                "client.put(url)",
                "client.delete(url)",
                "sender.send_request(Request::builder().uri(url))",
                "hyper::Uri::from_maybe_shared(url)",
            ],
        );
    }

    #[test]
    fn decoders_reach_the_input_check() {
        reports(
            "security.unsafe-deserialization",
            &[
                "serde_yaml::from_slice(body)",
                "bincode::deserialize(body)",
                "rmp_serde::from_slice(body)",
                "serde_pickle::from_reader(body)",
            ],
        );
    }

    #[test]
    fn renderers_reach_the_html_check() {
        reports(
            "security.template-injection-xss",
            &[
                r#"Html(format!("{name}"))"#,
                r#"response.body(format!("{name}"))"#,
                r#"PreEscaped(format!("{name}"))"#,
                r#"Markup::new(format!("{name}"))"#,
                "engine.render_str(name)",
            ],
        );
    }

    #[test]
    fn tls_calls_reach_the_verification_check_independently() {
        for call in [
            "client.danger_accept_invalid_certs(true)",
            "TlsConfig::builder().disable_verification(true)",
            "connector.set_verify_hostname(false)",
        ] {
            reports("security.tls-verification-disabled", &[call]);
        }
    }
}
