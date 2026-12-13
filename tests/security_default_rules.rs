//! Exercise default security findings through the built `gruff-rs` CLI.
//!
//! Temporary projects exercise the default scan, hook exit codes, changed-line scope, baselines and exclusions.
//! The fixtures also check that safe shapes stay quiet and an in-test listener appears as a counted suppression.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::{tempdir, TempDir};

/// The five rules this file checks, each reported once by the probe project.
const RULES: [&str; 5] = [
    "security.github-actions-broad-permissions",
    "security.hardcoded-bind-all-interfaces",
    "security.jwt-verify-bypass",
    "security.plaintext-transport-literal",
    "security.timing-safe-comparison",
];

/// A URL path segment the plaintext finding must never copy into a report or baseline; it names only the host.
const URL_PATH_MARKER: &str = "m96-probe-path";

/// One firing shape for each Rust rule, then the bind-all safe shapes: loopback, CIDR, prefix check and client-only use.
const LIB_SOURCE: &str = r#"//! Probe.
/// Listener address for every interface.
pub fn listen() -> &'static str { "0.0.0.0:8080" }
/// Compare a computed MAC with `==`.
pub fn check(key: &ring::hmac::Key, body: &[u8], sent: &[u8]) -> bool {
    ring::hmac::sign(key, body).as_ref() == sent
}
/// Read claims without verifying the signature.
pub fn claims(token: &str) -> Option<String> {
    let data = jsonwebtoken::dangerous::insecure_decode::<Claims>(token).ok()?;
    Some(data.claims.sub)
}
/// Send a request over plain HTTP.
pub fn fetch() {
    let _ = reqwest::blocking::get("http://api.example.com/v1/m96-probe-path");
}
/// Loopback listener.
pub fn local() -> &'static str { "127.0.0.1:8080" }
/// Allow-list entry for every IPv4 address.
pub fn any_network() -> &'static str { "0.0.0.0/0" }
/// Say whether an address listens on every interface.
pub fn is_wildcard(addr: &str) -> bool { addr.starts_with("0.0.0.0") }
/// Connect a client to a wildcard address.
pub fn client() {
    let addr = "0.0.0.0:9000";
    let _ = Endpoint::client(addr);
}
"#;

/// A test file with the bind-all shape, which the security test-path skip counts instead of reporting.
const TEST_SOURCE: &str =
    "//! Test.\n/// Listen.\npub fn listen() -> &'static str { \"0.0.0.0:9\" }\n";

/// A workflow-level `write-all` grant, the broad shape.
const BROAD_WORKFLOW: &str =
    "name: ci\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n";

/// The broad-permission safe shapes: `read-all`, a workflow-level write confined to one concrete job, and a job-level write.
const QUIET_WORKFLOWS: [(&str, &str); 3] = [
    (
        "read.yml",
        "name: read\npermissions: read-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    ),
    (
        "release.yml",
        "name: release\npermissions:\n  contents: write\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    ),
    (
        "label.yml",
        "name: label\njobs:\n  label:\n    runs-on: ubuntu-latest\n    permissions:\n      issues: write\n    steps:\n      - run: echo ok\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    ),
];

/// Write the probe project: a manifest, the library, a test file and four workflows.
///
/// Returns the temporary directory, which removes the project when dropped; panics when a write fails.
fn probe_project() -> TempDir {
    let project = tempdir().expect("project");
    let root = project.path();
    for dir in ["src", "tests", ".github/workflows"] {
        fs::create_dir_all(root.join(dir)).expect("project dir");
    }
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", LIB_SOURCE),
        ("tests/net.rs", TEST_SOURCE),
        (".github/workflows/ci.yml", BROAD_WORKFLOW),
    ];
    for (path, text) in files {
        fs::write(root.join(path), text).expect("project file");
    }
    for (name, text) in QUIET_WORKFLOWS {
        fs::write(root.join(".github/workflows").join(name), text).expect("workflow");
    }
    project
}

/// Start the built gruff binary from `cwd`. Pass each option and operand in `command` separated by one space.
///
/// Returns the exit status and captured stdout and stderr. Panics if the process cannot start or its output cannot be read.
fn run_gruff(cwd: &Path, command: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gruff-rs"))
        .current_dir(cwd)
        .arg("--no-interaction")
        .args(command.split(' '))
        .output()
        .expect("run gruff-rs")
}

/// Parse the JSON report on `output`'s stdout.
///
/// Returns the report; panics with stdout and stderr when stdout is not JSON.
fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "not JSON ({error}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Keep the findings of the five checked rules from a report.
///
/// `report` is a parsed analysis or hook report.
/// Returns those findings in report order; empty when the report has none.
fn security_findings(report: &Value) -> Vec<Value> {
    report["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| RULES.iter().any(|rule| finding["ruleId"] == *rule))
        .cloned()
        .collect()
}

/// Give the file and line of each checked finding, by rule.
///
/// `findings` are the checked rules' findings.
/// Returns one `(rule, file, line)` row per finding, sorted.
fn locations(findings: &[Value]) -> Vec<(String, String, u64)> {
    let mut rows: Vec<(String, String, u64)> = findings
        .iter()
        .map(|finding| {
            (
                finding["ruleId"].as_str().unwrap_or_default().to_string(),
                finding["file"].as_str().unwrap_or_default().to_string(),
                finding["line"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// The one location each rule reports in the probe project, sorted as `locations` sorts.
///
/// Returns the five expected `(rule, file, line)` rows.
fn expected_locations() -> Vec<(String, String, u64)> {
    [
        (RULES[0], ".github/workflows/ci.yml", 2),
        (RULES[1], "src/lib.rs", 3),
        (RULES[2], "src/lib.rs", 10),
        (RULES[3], "src/lib.rs", 15),
        (RULES[4], "src/lib.rs", 6),
    ]
    .iter()
    .map(|(rule, file, line)| (rule.to_string(), file.to_string(), *line))
    .collect()
}

/// The hook and a default scan report each rule once with no config, the safe shapes stay quiet, the hook keeps its
/// `gruff.hook.v2` envelope and exit rules, and the test file's bind-all value is a counted `builtInTestPath` skip.
#[test]
fn hook_and_default_scan_report_the_security_rules() {
    let project = probe_project();
    let root = project.path();

    let hook = run_gruff(root, "hook --no-config --format json");
    assert_eq!(
        hook.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&hook.stderr)
    );
    let hook_report = report(&hook);
    assert_eq!(hook_report["contractVersion"], "gruff.hook.v2");
    assert_eq!(
        locations(&security_findings(&hook_report)),
        expected_locations()
    );
    let skips: Vec<&Value> = hook_report["suppressions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["source"] == "built-in" && row["rule"] == RULES[1])
        .collect();
    assert_eq!(skips.len(), 1, "{skips:?}");
    assert_eq!(skips[0]["path"], "tests/net.rs");
    assert_eq!(skips[0]["suppressed"], 1);

    let gated = run_gruff(root, "hook --no-config --format json --fail-on warning");
    assert_eq!(gated.status.code(), Some(1));
    assert_eq!(report(&gated)["contractVersion"], "gruff.hook.v2");

    let scan = run_gruff(root, "analyse --no-config --format json --fail-on none");
    assert_eq!(scan.status.code(), Some(0));
    assert_eq!(
        locations(&security_findings(&report(&scan))),
        expected_locations()
    );
}

/// The plaintext warning survives a change to the send line in hunk scope.
#[test]
fn plaintext_builder_warning_reaches_the_send_line_in_hunk_scope() {
    let project = probe_project();
    let root = project.path();
    fs::write(
        root.join("src/send.rs"),
        "pub fn fetch() {\n    let client = reqwest::blocking::Client::new();\n    let request = client.get(\"http://api.example.com/items\");\n    let _ = request.send();\n}\n",
    )
    .expect("source");
    let output = run_gruff(
        root,
        "hook src/send.rs --no-config --format json --changed-ranges 4-4 --changed-scope hunk",
    );
    assert_eq!(output.status.code(), Some(0), "{:?}", output.stderr);
    let findings = security_findings(&report(&output));
    assert_eq!(
        locations(&findings),
        [(RULES[3].to_string(), "src/send.rs".to_string(), 3)],
    );
    assert_eq!(findings[0]["endLine"], 4);
}

/// Each finding carries a fingerprint and a baseline identity, a generated baseline hides all five while a new
/// plaintext request still fails `--fail-on-new`, `--exclude-rule` and a config `exclude` entry remove one rule each,
/// and neither reports nor the baseline copy the URL path the code sends to.
#[test]
fn security_findings_take_baselines_exclusions_and_identity() {
    let project = probe_project();
    let root = project.path();

    let scan = run_gruff(root, "analyse --no-config --format json --fail-on none");
    assert!(!String::from_utf8_lossy(&scan.stdout).contains(URL_PATH_MARKER));
    for finding in security_findings(&report(&scan)) {
        assert!(
            finding["fingerprint"]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "{finding}"
        );
    }
    let generate = run_gruff(
        root,
        "analyse --no-config --generate-baseline base.json --format json --fail-on none",
    );
    assert_eq!(generate.status.code(), Some(0));
    let baseline_text = fs::read_to_string(root.join("base.json")).expect("baseline");
    assert!(!baseline_text.contains(URL_PATH_MARKER));
    let baseline: Value = serde_json::from_str(&baseline_text).expect("baseline JSON");
    for rule in RULES {
        let rows: Vec<&Value> = baseline["occurrences"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|row| row["ruleId"] == rule)
            .collect();
        assert_eq!(rows.len(), 1, "{rule}: {rows:?}");
        assert!(rows[0]["identity"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
    }
    let compared = report(&run_gruff(
        root,
        "analyse --no-config --baseline base.json --format json --fail-on none",
    ));
    assert!(security_findings(&compared).is_empty());
    assert_eq!(compared["baseline"]["newFindings"], 0);

    fs::write(
        root.join("src/sync.rs"),
        "//! Sync.\n/// Push.\npub fn push() { let _ = reqwest::blocking::get(\"http://sync.example.com/\"); }\n",
    )
    .expect("new source");
    let gated = run_gruff(root, "hook --no-config --baseline base.json --fail-on-new");
    assert_eq!(gated.status.code(), Some(1));
    let new_findings = security_findings(&report(&gated));
    assert_eq!(
        locations(&new_findings),
        [(RULES[3].to_string(), "src/sync.rs".to_string(), 3)]
    );
    assert_eq!(new_findings[0]["baselineStatus"], "new");
    fs::remove_file(root.join("src/sync.rs")).expect("remove new source");

    let excluded = run_gruff(
        root,
        "analyse --no-config --format json --fail-on none --exclude-rule security.timing-safe-comparison",
    );
    let excluded_rules: Vec<String> = locations(&security_findings(&report(&excluded)))
        .into_iter()
        .map(|(rule, _, _)| rule)
        .collect();
    assert_eq!(excluded_rules, RULES[..4].to_vec());

    fs::write(
        root.join(".gruff-rs.yaml"),
        "schemaVersion: gruff-rs.config.v1\nexclude:\n  - rule: security.plaintext-transport-literal\n    paths: [\"src/lib.rs\"]\n    reason: probe sends to a reviewed endpoint\n",
    )
    .expect("config");
    let configured_run = run_gruff(root, "analyse --format json --fail-on none");
    assert_eq!(
        configured_run.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&configured_run.stderr)
    );
    let configured = report(&configured_run);
    let configured_rules: Vec<String> = locations(&security_findings(&configured))
        .into_iter()
        .map(|(rule, _, _)| rule)
        .collect();
    assert!(
        !configured_rules.iter().any(|rule| rule == RULES[3]),
        "{configured_rules:?}"
    );
    assert_eq!(configured_rules.len(), 4, "{configured_rules:?}");
    assert!(configured["suppressions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|row| row["rule"] == RULES[3] && row["suppressed"] == 1));
}
