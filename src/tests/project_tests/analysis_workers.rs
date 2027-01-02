//! A scan gives the same report whether its files are analysed on one thread or on several.
//!
//! Tests choose the worker count by setting the CPU count the worker policy reads, through `force_cpu_count`.

use super::*;
use crate::analysis_workers::{
    analysis_worker_count, run_two_phases, worker_count_for, TEST_CPU_COUNT,
};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Condvar, PoisonError};
use std::time::{Duration, Instant};

/// Keeps the CPU count a test chose in place until it is dropped, then gives the policy the machine's count again.
///
/// Its lock keeps two tests that choose a count from running at the same time; other tests may run with the chosen count,
/// which changes how many workers they use but not what their scans report.
struct ForcedCpuCount {
    _lock: MutexGuard<'static, ()>,
}

impl Drop for ForcedCpuCount {
    /// Give the worker policy the machine's CPU count again before the lock is released.
    ///
    /// Returns unit.
    fn drop(&mut self) {
        TEST_CPU_COUNT.store(0, Ordering::SeqCst);
    }
}

/// Make the worker policy read `count` CPUs until the returned guard is dropped.
///
/// Returns the guard; a second call waits until the first guard is dropped.
fn force_cpu_count(count: usize) -> ForcedCpuCount {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let lock = LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        // A panicking test drops its guard and restores the CPU policy before this lock is reused.
        .unwrap_or_else(PoisonError::into_inner);
    TEST_CPU_COUNT.store(count, Ordering::SeqCst);
    ForcedCpuCount { _lock: lock }
}

#[test]
pub(crate) fn worker_count_follows_cpus_up_to_eight_and_never_exceeds_files() {
    assert_eq!(
        worker_count_for(1, 24),
        1,
        "a one-file scan, as the agent hook runs it, stays on the calling thread"
    );
    assert_eq!(worker_count_for(5_000, 24), 8);
    assert_eq!(worker_count_for(5_000, 4), 4);
    assert_eq!(worker_count_for(3, 24), 3);
    let _cpus = force_cpu_count(2);
    assert_eq!(analysis_worker_count(5_000), 2);
}

/// Tracks peak first-phase concurrency while the test holds workers at a barrier.
#[derive(Default)]
struct ReadOverlap {
    in_flight: usize,
    peak_in_flight: usize,
    released: bool,
}

#[test]
pub(crate) fn two_phase_runner_reads_as_many_files_at_once_as_it_has_workers() {
    let overlap = Mutex::new(ReadOverlap::default());
    let changed = Condvar::new();
    let (facts, outcomes, ()) = run_two_phases(
        8,
        4,
        |index| {
            let mut state = overlap.lock().expect("overlap lock");
            state.in_flight += 1;
            state.peak_in_flight = state.peak_in_flight.max(state.in_flight);
            if state.in_flight == 4 {
                state.released = true;
                changed.notify_all();
            }
            // A runner that reads one file at a time never reaches four calls, so the first call gives up after a bounded wait.
            let (mut state, wait) = changed
                .wait_timeout_while(state, Duration::from_secs(10), |state| !state.released)
                .expect("overlap lock");
            state.released |= wait.timed_out();
            state.in_flight -= 1;
            (Some(index), index)
        },
        |_: &mut Vec<usize>| ((), || ()),
        |index, _: &()| index,
    );
    assert_eq!(overlap.lock().expect("overlap lock").peak_in_flight, 4);
    assert_eq!(facts, (0..8).collect::<Vec<_>>());
    assert_eq!(outcomes, (0..8).map(Some).collect::<Vec<_>>());
}

#[test]
pub(crate) fn two_phase_runner_joins_results_in_file_order_whichever_file_finishes_first() {
    let last_file_done = Mutex::new(false);
    let changed = Condvar::new();
    let (facts, outcomes, ()) = run_two_phases(
        6,
        4,
        |index| {
            // File 0 waits until the last file is read, so its fact reaches the calling thread after all the others.
            if index == 0 {
                let state = last_file_done.lock().expect("order lock");
                let _ = changed
                    .wait_timeout_while(state, Duration::from_secs(10), |done| !*done)
                    .expect("order lock");
            }
            if index == 5 {
                *last_file_done.lock().expect("order lock") = true;
                changed.notify_all();
            }
            (Some(index), index)
        },
        |_: &mut Vec<usize>| ((), || ()),
        |index, _: &()| index * 10,
    );
    assert_eq!(facts, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(
        outcomes,
        vec![Some(0), Some(10), Some(20), Some(30), Some(40), Some(50)]
    );
}

#[test]
pub(crate) fn two_phase_runner_raises_a_worker_panic_on_the_calling_thread() {
    for failing_phase in ["first", "second"] {
        let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
            run_two_phases(
                8,
                4,
                |index| {
                    if failing_phase == "first" && index == 3 {
                        panic!("a rule failed on file 3");
                    }
                    (Some(index), index)
                },
                |_: &mut Vec<usize>| ((), || ()),
                |index, _: &()| {
                    if failing_phase == "second" && index == 3 {
                        panic!("a rule failed on file 3");
                    }
                    index
                },
            )
        }));
        let payload = caught.expect_err("the worker's panic reaches the calling thread");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"a rule failed on file 3"),
            "{failing_phase} phase"
        );
    }
}

#[test]
pub(crate) fn two_phase_runner_releases_waiting_workers_when_a_later_worker_panics() {
    // Workers are joined in the order they started. When the last one panics in the first phase, the second phase never
    // starts, and the three workers joined before it must still be released from waiting for it.
    let last_worker_failed = Arc::new(AtomicBool::new(false));
    let failed = Arc::clone(&last_worker_failed);
    let (result_sender, result) = mpsc::channel();
    std::thread::spawn(move || {
        let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
            run_two_phases(
                8,
                4,
                |index| {
                    if std::thread::current().name() == Some("gruff-analysis-3") {
                        failed.store(true, Ordering::SeqCst);
                        panic!("a rule failed on the last worker");
                    }
                    // Hold each other worker's first file until the last worker has failed, so it cannot take every file.
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while !failed.load(Ordering::SeqCst) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    (Some(index), index)
                },
                |_: &mut Vec<usize>| ((), || ()),
                |index, _: &()| index,
            )
        }));
        let message = caught.err().and_then(|payload| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_string())
        });
        let _ = result_sender.send(message);
    });
    let message = result
        .recv_timeout(Duration::from_secs(30))
        .expect("the run ends instead of leaving workers waiting for a second phase");
    assert!(last_worker_failed.load(Ordering::SeqCst));
    assert_eq!(message.as_deref(), Some("a rule failed on the last worker"));
}

#[test]
pub(crate) fn two_phase_runner_releases_waiting_workers_when_the_calling_thread_panics() {
    // The workers have reported every fact and wait for their second phase when the project rules fail.
    let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
        run_two_phases(
            8,
            4,
            |index| (Some(index), index),
            |_: &mut Vec<usize>| -> ((), fn()) { panic!("a project rule failed") },
            |index, _: &()| index,
        )
    }));
    let payload = caught.expect_err("the calling thread's panic ends the run instead of a hang");
    assert_eq!(
        payload.downcast_ref::<&str>(),
        Some(&"a project rule failed")
    );
}

/// One scan's rendered reports and exit code, which must not depend on the worker count.
#[derive(Debug, PartialEq)]
struct ScanOutput {
    json: String,
    text: String,
    sarif: String,
    exit_code: usize,
}

/// Scan the whole project at `project_root` with the worker policy reading `cpus` CPUs, as `gruff-rs analyse .` does.
///
/// The report's timestamp is fixed, so two scans can be compared byte for byte.
/// Returns the JSON, text and SARIF reports with the exit code, and the parsed JSON report for the fixture checks.
fn scan_with_cpus(project_root: &Path, cpus: usize) -> (ScanOutput, Value) {
    let _cpus = force_cpu_count(cpus);
    let mut report = run_project_analysis(
        project_root,
        AnalysisOptions {
            paths: vec![PathBuf::from(".")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds");
    report.run.generated_at = "2026-12-07T00:00:00+00:00".to_string();
    let outcome = RunOutcome::classify(&report, FailThreshold::None, None);
    report.machine_context.exit_code = outcome.numeric_code();
    let output = ScanOutput {
        json: render_report(&report, OutputFormat::Json),
        text: render_report(&report, OutputFormat::Text),
        sarif: render_report(&report, OutputFormat::Sarif),
        exit_code: outcome.numeric_code(),
    };
    let json = serde_json::from_str(&output.json).expect("JSON report parses");
    (output, json)
}

/// Write a crate under `root` that exercises project findings, inline suppressions and external test ownership.
/// It includes one file near the parser's nesting limit and three files that leave the initial scan incomplete.
///
/// Returns unit; panics when a file cannot be written.
fn write_worker_fixture(root: &Path) {
    let src = root.join("src");
    fs::create_dir_all(&src).expect("src directory");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"workers\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(
        src.join("lib.rs"),
        "mod alpha;\nmod beta;\nmod broken;\nmod deep;\nmod delta;\nmod gamma;\nmod nested;\nmod nul;\nmod suppressed;\n\n#[cfg(test)]\nmod tests;\n",
    )
    .expect("crate root");
    fs::write(
        src.join("tests.rs"),
        "fn setup(value: Option<i32>) -> i32 {\n    value.unwrap()\n}\nfn stop() { panic!(\"missing\"); }\n",
    )
    .expect("external test module");
    let wide = "a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32, h: i32";
    fs::write(
        src.join("suppressed.rs"),
        format!("#[allow(clippy::too_many_arguments)]\npub(crate) fn wide({wide}) -> i32 {{\n    a + b + c + d + e + f + g + h\n}}\n"),
    )
    .expect("suppressed file");
    // A file at the deepest nesting gruff-rs parses needs the analysis stack on whichever thread reads it.
    for (name, depth) in [("deep", 300), ("nested", 250)] {
        fs::write(
            src.join(format!("{name}.rs")),
            format!(
                "pub(crate) fn {name}() -> i32 {{\n    {}1{}\n}}\n",
                "(".repeat(depth),
                ")".repeat(depth)
            ),
        )
        .expect("nested file");
    }
    fs::write(src.join("broken.rs"), "pub(crate) fn broken( {\n").expect("broken file");
    fs::write(src.join("nul.rs"), b"pub(crate) fn nul() {}\n// \0\n").expect("NUL file");
    for name in ["alpha", "beta", "gamma", "delta"] {
        fs::write(
            src.join(format!("{name}.rs")),
            format!("pub(crate) fn {name}_value(input: Option<i32>) -> i32 {{\n    let foo = input.unwrap();\n    foo + 1\n}}\n"),
        )
        .expect("plain file");
    }
}

/// Report whether the JSON report holds a finding of `rule_id` in `file_path`.
///
/// Returns true when such a finding is listed.
fn has_finding(json: &Value, rule_id: &str, file_path: &str) -> bool {
    json["findings"].as_array().is_some_and(|findings| {
        findings
            .iter()
            .any(|finding| finding["ruleId"] == rule_id && finding["file"] == file_path)
    })
}

/// Collect each diagnostic's type and message from the JSON report.
///
/// Returns one `type: message` line per diagnostic, in report order.
fn diagnostic_lines(json: &Value) -> Vec<String> {
    json["diagnostics"]
        .as_array()
        .expect("diagnostics array")
        .iter()
        .map(|diagnostic| format!("{}: {}", diagnostic["type"], diagnostic["message"]))
        .collect()
}

#[test]
pub(crate) fn analyse_report_is_the_same_with_one_worker_and_four() {
    let _guard = analysis_lock();
    let project = tempdir().expect("tempdir");
    write_worker_fixture(project.path());

    let (one_worker, json) = scan_with_cpus(project.path(), 1);
    let (four_workers, _) = scan_with_cpus(project.path(), 4);
    assert_eq!(one_worker, four_workers);
    // The fixture reaches every path a worker hands back: diagnostics, suppressions and project rules.
    assert_eq!(one_worker.exit_code, 2);
    let diagnostics = diagnostic_lines(&json).join("\n");
    assert!(
        diagnostics.contains("Rust source contains a NUL byte."),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("brackets nest more than 256 levels deep"),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("cannot parse string into token stream"),
        "{diagnostics}"
    );
    assert!(
        json["suppressions"].as_array().is_some_and(|rows| rows
            .iter()
            .any(|row| row["source"] == "inline" && row["rule"] == "size.parameter-count")),
        "{}",
        json["suppressions"]
    );
    assert!(has_finding(&json, "docs.missing-readme", "README.md"));
    // Files that cannot be parsed make the scan partial, so the test module's owner is unproved and its warning stays.
    assert!(has_finding(&json, "waste.unwrap-expect", "src/tests.rs"));
    assert!(has_finding(
        &json,
        "error-handling.production-panic",
        "src/tests.rs"
    ));

    for name in ["broken", "deep", "nul"] {
        fs::remove_file(project.path().join("src").join(format!("{name}.rs"))).expect("remove");
    }
    let (one_worker, json) = scan_with_cpus(project.path(), 1);
    let (four_workers, _) = scan_with_cpus(project.path(), 4);
    assert_eq!(one_worker, four_workers);
    // A complete scan proves the test module from its parent, and the workers receive that proof.
    assert!(!has_finding(&json, "waste.unwrap-expect", "src/tests.rs"));
    assert!(!has_finding(
        &json,
        "error-handling.production-panic",
        "src/tests.rs"
    ));
    assert!(has_finding(&json, "waste.unwrap-expect", "src/alpha.rs"));
}

/// A helper may be loaded from outside the selected folder. Each production rule needs the same proof on its own.
#[test]
fn external_module_ownership_agrees_across_scan_scopes() {
    let _guard = analysis_lock();
    let project = tempdir().expect("tempdir");
    let root = project.path();
    baseline_with_lib(root, "pub mod panel;\npub mod live;\n");
    fs::create_dir(root.join("src/panel")).unwrap();
    let child = "src/panel/fake.rs";
    let helper =
        "pub fn load(v: Option<u8>) { v.unwrap(); }\npub fn stop() { panic!(\"missing\"); }\n";
    fs::write(root.join(child), helper).unwrap();
    fs::write(root.join("src/panel.rs"), "#[cfg(test)] pub mod fake;\n").unwrap();
    let too_many_places = format!(
        "{}mod a {{ mod b; }}",
        "#[cfg_attr(x, path = \"y\")] ".repeat(40)
    );

    for (other, expected) in [
        ("", 0),
        ("#[cfg(test)] #[path = \"panel/fake.rs\"] mod other;", 0),
        ("#[path = \"panel/fake.rs\"] mod other;", 1),
        ("mod nested { include!(\"panel/fake.rs\"); }", 1),
        (
            "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/panel/fake.rs\"));",
            1,
        ),
        ("fn load() { #[path = \"panel/fake.rs\"] mod other; }", 1),
        (
            "#[cfg(test)] fn load() { include!(concat!(\"panel/\", \"fake.rs\")); }",
            0,
        ),
        ("#[cfg(test)] impl Reader { fn load() { include!(concat!(\"panel/\", \"fake.rs\")); } }", 0),
        ("impl Reader { #[cfg(test)] fn load() { include!(concat!(\"panel/\", \"fake.rs\")); } }", 0),
        ("impl Reader { fn load() { include!(concat!(\"panel/\", \"fake.rs\")); } }", 1),
        ("#[cfg_attr(unix, path = \"panel/fake.rs\")] mod other;", 1),
        // The path of an inline module is the folder that holds its files.
        ("#[path = \"panel\"] mod shown { mod fake; }", 1),
        ("#[cfg_attr(unix, path = \"panel\")] mod shown { mod fake; }", 1),
        ("#[path = \"panel\"] mod shown { #[path = \"fake.rs\"] mod other; }", 1),
        ("mod outer { #[path = \"../../panel\"] mod shown { mod fake; } }", 1),
        ("#[path = \"..\"] mod outer { #[path = \"src/panel\"] mod shown { mod fake; } }", 1),
        ("#[cfg(test)] #[path = \"panel\"] mod shown { mod fake; }", 0),
        ("#[path = \"elsewhere\"] mod shown { mod fake; }", 0),
        (too_many_places.as_str(), 1),
    ] {
        fs::write(root.join("src/live.rs"), other).unwrap();
        for rule in ["waste.unwrap-expect", "error-handling.production-panic"] {
            write_config(root, &format!("rules:\n  select: [{rule}]\n"));
            for scope in [".", "src/panel", child] {
                let options = AnalysisOptions {
                    paths: vec![PathBuf::from(scope)],
                    ..default_test_options()
                };
                let report = run_project_analysis(root, options).unwrap();
                assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
                assert_eq!(report.findings.len(), expected, "{other} {scope} {rule}");
                assert!(report
                    .findings
                    .iter()
                    .all(|row| row.file_path == child && row.rule_id == rule));
                if scope != "." {
                    assert_eq!(report.paths.analysed_files, 1);
                }
            }
        }
    }
}

/// A path-loaded parent resolves its ordinary child beside its own file in both a full scan and a scan of the child alone.
#[test]
fn path_loaded_parent_keeps_its_sibling_in_production() {
    let _guard = analysis_lock();
    let project = tempdir().expect("tempdir");
    let root = project.path();
    baseline_with_lib(
        root,
        "#[path=\"live.rs\"] mod live;\n#[cfg(test)] #[path=\"shared.rs\"] mod tests;\n",
    );
    fs::write(root.join("src/live.rs"), "mod shared;\n").unwrap();
    fs::write(
        root.join("src/shared.rs"),
        "pub fn read(v: Option<u8>) { v.unwrap(); }\n",
    )
    .unwrap();
    write_config(root, "rules:\n  select: [waste.unwrap-expect]\n");
    for scope in [".", "src/shared.rs"] {
        let options = AnalysisOptions {
            paths: vec![PathBuf::from(scope)],
            ..default_test_options()
        };
        let report = run_project_analysis(root, options).unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.file_path == "src/shared.rs"
                    && finding.rule_id == "waste.unwrap-expect"),
            "{scope}"
        );
    }
}

/// Cargo roots resolve modules beside the target. An independent target must also keep its descendants in production.
#[test]
fn nested_cargo_targets_and_ambiguous_modules_keep_production_findings() {
    let helper = "pub fn stop() { panic!(\"missing\"); }\n";
    let manifest = "[package]\nname = 'app'\nversion = '0.1.0'\nautobins = false\n[[bin]]\nname = 'tool'\npath = 'src/bin/tool.rs'\n[[bin]]\nname = 'live'\npath = 'src/panel/live.rs'\n";
    let files = [
        ("app/Cargo.toml", manifest),
        ("app/src/lib.rs", "mod panel;\nmod tests;\n"),
        ("app/src/tests.rs", helper),
        ("app/src/bin/tool.rs", "#[cfg(test)] mod helper;\n"),
        ("app/src/bin/helper.rs", helper),
        (
            "app/src/panel.rs",
            "#[cfg(test)] mod live;\n#[cfg(test)] mod shared;\n#[cfg(test)] mod both;\n",
        ),
        (
            "app/src/panel/live.rs",
            "mod shared;\nfn main() { panic!(\"missing\"); }\n",
        ),
        ("app/src/panel/shared.rs", helper),
        ("app/src/panel/both.rs", helper),
        ("app/src/panel/both/mod.rs", helper),
    ];
    assert_eq!(
        crate::tests::rule_behaviours::flagged("error-handling.production-panic", &files),
        [
            ("app/src/panel/both.rs".to_string(), 1),
            ("app/src/panel/both/mod.rs".to_string(), 1),
            ("app/src/panel/live.rs".to_string(), 2),
            ("app/src/panel/shared.rs".to_string(), 1),
            ("app/src/tests.rs".to_string(), 1),
        ]
    );
}

/// Test-only ownership changes production checks, while the test-quality and path-based rules keep their own scope.
#[test]
fn external_test_helpers_keep_test_quality_and_redacted_jwt_findings() {
    let _guard = analysis_lock();
    let project = tempdir().expect("tempdir");
    let root = project.path();
    baseline_with_lib(
        root,
        "#[cfg(all(test, feature = \"demo\"))] mod panel { mod fake; }\n",
    );
    fs::create_dir_all(root.join("src/panel/fake")).unwrap();
    let child = "src/panel/fake/mod.rs";
    fs::write(
        root.join(child),
        r#"
struct Server;
impl Server {
    async fn load(value: Option<u8>) {
        value.unwrap_or_else(|| panic!("missing"));
        value.unwrap();
    }
}
#[test]
fn exercise() {
    let input = Some(1).unwrap();
    assert!("eyJfixture.placeholder.invalid".contains('.'));
}
"#,
    )
    .unwrap();
    let quality = "test-quality.unwrap-in-test";
    let jwt = "sensitive-data.jwt-token";
    for selection in [
        quality.to_owned(),
        format!("{quality}, {jwt}, waste.unwrap-expect, error-handling.production-panic"),
    ] {
        write_config(root, &format!("rules:\n  select: [{selection}]\n"));
        let report = run_project_analysis(root, default_test_options()).unwrap();
        assert!(report.diagnostics.is_empty());
        assert_eq!(
            report.findings.len(),
            if selection == quality { 1 } else { 2 }
        );
        assert!(report.findings.iter().all(|row| row.file_path == child));
        assert!(report.findings.iter().any(|row| row.rule_id == quality));
        if selection != quality {
            let marker = report
                .findings
                .iter()
                .find(|row| row.rule_id == jwt)
                .unwrap();
            assert_eq!(marker.metadata["preview"], "[redacted:jwt]");
        }
    }
}

mod module_loading {
    //! Check the edited helper alone. The owner and any siblings supply context but must not enter the scan.
    //! Each case preserves the warning lines of the build that parsed every possible owner.

    use super::*;

    const HELPER: &str = r#"//! Helpers.
    /// Runs it.
    pub fn helper(value: Option<u32>) -> u32 {
        let a = value.unwrap();
        let b = std::fs::read_to_string("x").unwrap();
        panic!("no {a} {b}");
    }
    "#;

    /// Analyse `target` with a library and an optional sibling, then check exactly which unwraps report.
    /// Returns unit. A missing or unparsed helper must fail even when both warnings should be absent.
    #[track_caller]
    fn check(lib: &str, target: &str, sibling: Option<(&str, &str)>, expected: &[usize]) {
        let dir = tempdir().expect("temporary project");
        let root = dir.path();
        baseline_with_lib(root, lib);
        for (path, text) in [(target, HELPER)].into_iter().chain(sibling) {
            let file = root.join(path);
            fs::create_dir_all(file.parent().expect("source directory")).expect("create directory");
            fs::write(file, text).expect("write source");
        }
        let report = analyse_project_paths(root, vec![PathBuf::from(target)]);
        assert_eq!(report.paths.scanned, [target]);
        assert!(
            !report.diagnostics.iter().any(RunDiagnostic::is_failure),
            "{lib:?}"
        );
        let lines: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| {
                finding.rule_id == "waste.unwrap-expect" && finding.file_path == target
            })
            .map(|finding| finding.line.expect("unwrap line"))
            .collect();
        assert_eq!(
            lines, expected,
            "{target} loaded from {lib:?} with {sibling:?}"
        );
    }

    #[test]
    fn test_only_loads_when_only_the_helper_is_selected() {
        let _guard = analysis_lock();
        let expected = &[];
        check("#[cfg(test)]\nmod t;\n", "src/t.rs", None, expected);
        check(
            "#[cfg(test)]\nmod // note\n t;\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod /* note */ t;\n",
            "src/t.rs",
            None,
            expected,
        );
        check("#[cfg(test)]\nmod r#t;\n", "src/t.rs", None, expected);
        check(
            "#[cfg(test)]\n#[path = \"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path\n // why\n = \n \"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path /* a */ = /* b */ \"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = r\"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = r#\"odd/x.rs\"#]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = \"odd/\\x78.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[/* see word */path = \"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[ // some word\npath = \"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[cfg_attr(test, path = \"odd/x.rs\")]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[cfg_attr(unix,path=\"odd/x.rs\")]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t { include!(\"odd/x.rs\"); }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t { include // c\n ! (\"odd/x.rs\"); }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t { include /* c */ ! (\"odd/x.rs\"); }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod a { mod t; }\n",
            "src/a/t.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = \"odd\"]\nmod a { mod x; }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check("#[cfg(test)]\nmod t;\n", "src/t/mod.rs", None, expected);
        check("#[cfg(test)]\nmod ét;\n", "src/ét.rs", None, expected);
        check("#[cfg(test)]\nmod\u{2028}t;\n", "src/t.rs", None, expected);
        check(
            "#[cfg(test)]\r\n#[path // c\r\n = \"odd/x.rs\"]\r\nmod t;\r\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check("#[cfg(test)]\nmod\x0bt;\n", "src/t.rs", None, expected);
        check(
            "#[cfg(test)]\nmod t;\nconst A: &str = \"path = \\\"x\\\" // mod t\";\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod a;\n",
            "src/a/t.rs",
            Some(("src/a.rs", "mod t;\n")),
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = \"odd/a.rs\"]\nmod q;\n",
            "src/odd/t.rs",
            Some(("src/odd/a.rs", "mod t;\n")),
            expected,
        );
    }

    #[test]
    fn production_loads_when_only_the_helper_is_selected() {
        let _guard = analysis_lock();
        let expected = &[4, 5];
        check("mod t;\n", "src/t.rs", None, expected);
        check(
            "#[cfg(test)]\n#[unsafe(path = \"odd/x.rs\")]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[r#path = \"odd/x.rs\"]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = concat!(\"odd/\", \"x.rs\")]\nmod t;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\n#[path = \"odd/x.rs\"]\nmod t;\n#[path = \"odd/x.rs\"]\nmod u;\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check("#[cfg(test)]\nmod t { pub fn a() {} }\n#[path // c\n = \"odd/x.rs\"]\nmod u;\n#[cfg(test)]\n#[path = \"odd/x.rs\"]\nmod v;\n", "src/odd/x.rs", None, expected);
        check(
            "#[cfg(test)]\nmod t { std::include!(\"odd/x.rs\"); }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "use std::include as inc;\n#[cfg(test)]\nmod t { inc!(\"odd/x.rs\"); }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t { include!(concat!(\"odd/\", \"x.rs\")); }\n",
            "src/odd/x.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t;\ninclude!(\"t.rs\");\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "cfg_if::cfg_if! { if #[cfg(test)] { mod t; } else { } }\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t;\ncfg_if::cfg_if! { if #[cfg(unix)] { mod t; } }\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "macro_rules! m { ($n:ident) => { mod $n; } }\n#[cfg(test)]\nm!(t);\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t;\nwrapped! { mod t; }\n",
            "src/t.rs",
            None,
            expected,
        );
        check(
            "#[cfg(test)]\nmod t;\n",
            "src/t.rs",
            Some(("src/broken.rs", "mod zz; fn ( {\n include!(\"q\");")),
            expected,
        );
        check(
            "#[cfg(test)]\nmod q { include!(\"odd/a.rs\"); }\n",
            "src/odd/t.rs",
            Some(("src/odd/a.rs", "mod t;\n")),
            expected,
        );
    }
}
