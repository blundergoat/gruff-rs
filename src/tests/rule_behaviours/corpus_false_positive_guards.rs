//! False positives found by scanning twelve public Rust repositories, each beside the nearest code that must still report.
//!
//! A fixture line that must report ends in `// reported`, so every other line proves that the rule stays quiet there.

use super::*;

#[test]
fn unwraps_with_a_visible_reason_stay_quiet() {
    assert_marked_lines_report(
        "waste.unwrap-expect",
        &[
            (
                "src/unwraps.rs",
                r#"use std::fmt::Write;
use std::sync::{Condvar, Mutex};
const BROKEN: &str = "the parser accepted an empty pattern";

fn poisoned(state: &Mutex<u32>, ready: &Condvar, worker: std::thread::JoinHandle<()>) {
    let guard = state.lock().unwrap();
    let _guard = ready.wait(guard).unwrap();
    worker.join().unwrap();
    let _busy = state.try_lock().unwrap(); // reported
    let _text = source.read().unwrap(); // reported
}

fn formatted(file: &mut std::fs::File, text: &mut String) {
    let mut bytes = Vec::new();
    write!(text, "a").unwrap();
    writeln!(&mut bytes, "b").unwrap();
    writeln!(file, "c").unwrap(); // reported
    let mut bytes = Vec::<u8>::new();
    write!(bytes, "d").unwrap();
    let mut short: String<4> = String::new();
    write!(short, "e").unwrap(); // reported
    let mut short = Vec::<u8, 4>::new();
    write!(short, "f").unwrap(); // reported
}

fn converted(data: &[u8], width: u32, name: &str) {
    let _address: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let _length = u32::from_be_bytes(data[4..8].try_into().unwrap());
    let _width = std::num::NonZeroU32::new(8).unwrap();
    let _file = name.rsplit('/').next().unwrap();
    let _head = name.splitn(2, ':').next().unwrap();
    let _parsed: u32 = name.parse().unwrap(); // reported
    let _year: u32 = name[0..4].parse().unwrap(); // reported
    let _given = std::num::NonZeroU32::new(width).unwrap(); // reported
    let _word = name.split_whitespace().next().unwrap(); // reported
    let _part = name.splitn(width as usize, ':').next().unwrap(); // reported
    let _line = data.split(b'\n').next().unwrap(); // reported
    let _range = Range::try_from(0, width).unwrap(); // reported
}

fn checked(name: Option<&str>, items: &mut Vec<u32>, path: &str) -> u32 {
    if name.is_some() && !name.unwrap().is_empty() {
        println!("{}", name.as_ref().unwrap());
    } else {
        name.unwrap(); // reported
    }
    if path.starts_with("./") {
        path.strip_prefix("./").unwrap();
        path.strip_prefix("../").unwrap(); // reported
    }
    if items.is_empty() {
        return 0;
    }
    let last = items.pop().unwrap();
    last + items.pop().unwrap() // reported
}

fn checked_under_another_name(name: Option<u32>, names: &[u32]) {
    if name.is_none() || names.len() == 0 {
        return;
    }
    let name = name.unwrap().checked_sub(1);
    name.unwrap(); // reported
    names.first().unwrap();
    match name {
        name if name.is_some() => name.unwrap(),
        name => name.unwrap(), // reported
    };
}

fn checked_too_early(mut words: std::vec::IntoIter<u32>, mut name: Option<u32>) -> u32 {
    if words.next().is_some() {
        return words.next().unwrap(); // reported
    }
    if name.is_some() {
        clear(&mut name);
        return name.unwrap(); // reported
    }
    0
}

fn checked_across_threads(owner: &std::sync::Weak<u32>, slot: &Mutex<Option<u32>>) {
    if lookup().is_some() {
        lookup().unwrap(); // reported
    }
    if owner.lookup().is_some() {
        owner.lookup().unwrap(); // reported
    }
    if owner.upgrade().is_some() {
        owner.upgrade().unwrap(); // reported
    }
    let slot = slot.lock().unwrap();
    if slot.is_some() {
        slot.unwrap();
    }
}

fn explained(name: Option<&str>) {
    name.expect(BROKEN);
    // The caller only passes a name it has read, so this cannot be None.
    name.unwrap();
    // Unwrap the name.
    name.unwrap(); // reported
    // TODO: this unwrap can fail.
    name.unwrap(); // reported
    // It is not always safe to unwrap here.
    name.unwrap(); // reported
    // let name = read().ok().unwrap();
    name.unwrap(); // reported
    let _first = name // cannot fail, because the caller has read the name
        .map(str::len)
        .unwrap();
}
"#,
            ),
            (
                "src/events.rs",
                "fn collect(events: &Events) { events.wait(5).unwrap(); } // reported\n",
            ),
        ],
    );
}

#[test]
fn files_below_a_test_only_module_are_test_code() {
    let helper = "pub fn helper(value: Option<u32>) -> u32 {\n    if value.is_none() { panic!(\"no value\"); }\n    value.unwrap()\n}\n";
    let gated = format!("#![cfg(test)]\nmod inner;\n{helper}");
    let files = [
        (
            "src/lib.rs",
            "//! Probe.\n#[cfg(test)]\nmod testing;\nmod gated;\nmod plain;\n#[cfg(test)]\n#[path = \"bin/tool.rs\"]\nmod tool;\n",
        ),
        ("src/bin/tool.rs", helper),
        ("src/testing/mod.rs", "cfg_loom! {\n    mod deep;\n}\n"),
        ("src/testing/deep.rs", helper),
        ("src/gated.rs", &gated),
        ("src/gated/inner.rs", helper),
        ("benches/speed.rs", helper),
        ("src/plain.rs", helper),
    ];
    let shipped = |line| [("src/bin/tool.rs", line), ("src/plain.rs", line)];
    let shipped = |line| shipped(line).map(|(path, line)| (path.to_string(), line));
    assert_eq!(flagged("waste.unwrap-expect", &files), shipped(3));
    assert_eq!(
        flagged("error-handling.production-panic", &files),
        shipped(1)
    );
    let testing = files[2];
    let unused = "fn spare() {}\nstruct Spare;\n";
    let files = [files[0], testing, ("src/testing/deep.rs", unused)];
    assert!(flagged("dead-code.unused-private-function", &files).is_empty());
    assert!(flagged("dead-code.unused-private-item-candidate", &files).is_empty());
    let deep = "    fn deep(a: u32) { if a > 1 { if a > 2 { if a > 3 { if a > 4 { if a > 5 { if a > 6 { stop(); } } } } } } }\n}\n";
    let blocks = format!("pub trait Shipped {{\n{deep}#[cfg(test)]\npub trait Fixture {{\n{deep}/// Multiplies.\nconst AREA: fn(u32) -> u32 = |side| side * side;\n");
    let files = [
        files[0],
        testing,
        ("src/testing/deep.rs", &blocks),
        ("src/plain.rs", &blocks),
    ];
    assert_eq!(
        flagged("complexity.nesting-depth", &files),
        [("src/plain.rs".to_string(), 2)]
    );
    assert_eq!(
        flagged("docs.missing-return-doc", &files),
        [("src/plain.rs".to_string(), 9)]
    );
}

#[test]
fn compiler_inputs_and_underscore_names_are_not_dead_code() {
    let files = [
        ("tests/ui/lint.rs", "struct Spare;\nfn unused() {}\n"),
        (
            "tests/derive_ui/field.rs",
            "struct Extra;\nfn unused() {}\n",
        ),
        ("src/ui/panel.rs", "struct Panel;\nfn unused() {}\n"),
        (
            "src/checks.rs",
            "fn _assert_send<T: Send>() {}\nstruct _Layout;\n",
        ),
    ];
    assert_eq!(
        flagged("dead-code.unused-private-function", &files),
        [("src/ui/panel.rs".to_string(), 2)]
    );
    assert_eq!(
        flagged("dead-code.unused-private-item-candidate", &files),
        [("src/ui/panel.rs".to_string(), 1)]
    );
}

#[test]
fn inherited_and_virtual_manifests_need_no_package_metadata() {
    let rule = "dependency.missing-package-metadata";
    let package = "[package]\nname = \"probe\"\nversion = \"0.1.0\"\n";
    // Cargo rejects a field that the workspace root does not define, so the root may live in another folder.
    let inherited = format!("{package}description.workspace = true\nlicense.workspace = true\n");
    let licensed = format!("{package}description = \"Probe.\"\nlicense-file = \"LICENSE\"\n");
    let private = format!("{package}publish = false\n");
    for quiet in [
        "[workspace]\nmembers = []\n",
        &inherited,
        &licensed,
        &private,
    ] {
        assert!(
            flagged(rule, &[("Cargo.toml", quiet)]).is_empty(),
            "{quiet}"
        );
    }
    let internal = format!("{package}publish = [\"internal\"]\n");
    for reported in [package, &internal] {
        assert_eq!(
            flagged(rule, &[("Cargo.toml", reported)]).len(),
            1,
            "{reported}"
        );
    }
}

#[test]
fn blocking_work_on_a_blocking_thread_is_allowed_in_async_functions() {
    assert_marked_lines_report(
        "concurrency.blocking-call-in-async",
        &[(
            "src/files.rs",
            r#"async fn handed_off() {
    tokio::task::spawn_blocking(|| std::fs::read("a")).await.ok();
}
async fn mentioned() {
    // Unlike std::fs::read, this does not block.
    tokio::fs::read("a").await.ok();
}
async fn lists() { // reported
    std::fs::read_dir("a").ok();
}
async fn passed_on(paths: Vec<String>) -> Vec<String> { // reported
    paths.into_iter().flat_map(std::fs::read_to_string).collect()
}
async fn after_hand_off() { // reported
    tokio::task::spawn_blocking(|| 1).await.ok();
    std::fs::write("a", "b").ok();
}
"#,
        )],
    );
}

#[test]
fn documented_quoted_and_mentioned_panics_are_not_production_panics() {
    assert_marked_lines_report(
        "error-handling.production-panic",
        &[(
            "src/panics.rs",
            r#"/// Reads a flag.
///
/// # Panics
///
/// Panics if the flag is not defined.
pub fn documented(name: &str) { panic!("{name}"); }

fn mentioned() {
    // This must not panic!() when the queue is empty.
}

fn generated() -> proc_macro2::TokenStream {
    quote! { panic!("unsupported") }
}

/// Reads a flag.
fn undocumented(name: &str) { panic!("{name}"); } // reported

/// Reads a flag. This never panics.
fn denied(name: &str) { panic!("{name}"); } // reported
"#,
        )],
    );
    for rule in [
        "error-handling.production-panic",
        "docs.missing-panics-section",
    ] {
        assert_marked_lines_report(
            rule,
            &[(
                "src/lib.rs",
                r#"/// Reads a flag.
///
/// # Panic
///
/// If the flag is not defined.
pub fn headed(name: &str) { panic!("{name}"); }

/// Reads a flag, which must be defined. This will panic otherwise.
pub fn described(name: &str) { panic!("{name}"); }

/// Reads a flag.
///
/// # Panic-free
///
/// Every flag has a default.
pub fn promised(name: &str) { panic!("{name}"); } // reported

/// Reads a flag.
pub fn silent(name: &str) { panic!("{name}"); } // reported
"#,
            )],
        );
    }
}

#[test]
fn rustdoc_that_states_the_contract_in_other_words_is_accepted() {
    assert_marked_lines_report(
        "docs.missing-return-doc",
        &[(
            "src/returns.rs",
            r#"/// Gets the queue length.
pub fn length() -> usize { 0 }
/// Creates a new queue.
pub fn queue() -> Vec<u8> { Vec::new() }
/// Checks if the queue is empty.
pub fn is_empty() -> bool { true }
/// True if the queue is closed.
pub fn is_closed() -> bool { true }
/// Sets whether the queue may grow.
pub fn growable() -> bool { true } // reported
/// Drains the queue.
pub fn drain() -> Vec<u8> { Vec::new() } // reported
"#,
        )],
    );
    assert_marked_lines_report(
        "docs.missing-errors-section",
        &[(
            "src/errors.rs",
            r#"/// Sends a value. If the channel is closed, this returns a [`SendError`].
pub fn send() -> Result<(), SendError> { Ok(()) }
/// Reads a value. If none is ready, `Err(io::ErrorKind::WouldBlock)` is returned.
pub fn try_read() -> Result<(), SendError> { Ok(()) }
pub fn undocumented() -> Result<(), SendError> { Ok(()) }
/// Sends a value and logs the error.
pub fn log() -> Result<(), SendError> { Ok(()) } // reported
"#,
        )],
    );
}

#[test]
fn rustdoc_included_from_a_file_is_not_reported_as_missing() {
    let source = "#[doc = include_str!(\"docs/route.md\")]\npub fn route(path: &str) -> Result<u32, String> { panic!(\"{path}\") }\npub fn bare() {}\n";
    let files = [("src/router.rs", source)];
    assert_eq!(
        flagged("docs.missing-public-doc", &files),
        [("src/router.rs".to_string(), 3)]
    );
    for rule in [
        "docs.missing-param-doc",
        "docs.missing-return-doc",
        "docs.missing-errors-section",
        "docs.missing-panics-section",
    ] {
        assert!(flagged(rule, &files).is_empty(), "{rule}");
    }
}

#[test]
fn documentation_rules_read_the_signature_of_the_function_itself() {
    assert_marked_lines_report(
        "docs.missing-safety-section",
        &[(
            "src/raw.rs",
            r#"/// Returns the first byte.
pub fn first(bytes: &[u8]) -> u8 {
    unsafe fn read(pointer: *const u8) -> u8 {
        unsafe { *pointer }
    }
    bytes[0]
}

/// Frees the buffer behind `pointer`.
pub unsafe extern "C" fn release(pointer: *mut u8) {} // reported
"#,
        )],
    );
    assert_marked_lines_report(
        "docs.missing-param-doc",
        &[(
            "src/visit.rs",
            r#"/// Visits a node of the given `type`.
pub fn visit(r#type: NodeType) {}

/// Visits a node.
pub fn enter(r#type: NodeType) {} // reported
"#,
        )],
    );
}

#[test]
fn a_safety_comment_covers_its_statement_and_neighbouring_impls() {
    let list = format!(
        "// SAFETY: a slot is only an integer, so any thread may own it.\n{}\nunsafe impl Sync for Slot {{}} // reported\n",
        "#[cfg(unix)]\nunsafe impl Send for Slot {}\n".repeat(50)
    );
    assert_marked_lines_report(
        "security.unsafe-block",
        &[
            ("src/list.rs", &list),
            (
                "src/raw.rs",
                r#"// SAFETY: the handle is only an integer, so any thread may own or read it.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

unsafe impl Send for Cursor {} // reported

// SAFETY: the guard is only an integer, so any thread may own it.
unsafe impl Send for Guard { }
// The cursor belongs to one reader.
unsafe impl Sync for Cursor {} // reported

// SAFETY: the guard is only an integer, so any thread may read it.
unsafe impl Sync for Guard {}
unsafe impl Owned for Guard { // reported
    type Owner = Handle;
}

// SAFETY: fine.
unsafe impl Send for Queue {}
unsafe impl Sync for Queue {} // reported

fn read(slot: &Slot, other: *const u8) -> Pair {
    // SAFETY: `slot` was written before it was shared, so it holds a value.
    slot
        .cell
        .with(|cell| unsafe { cell.read() });
    // SAFETY: both pointers come from live references, so they are valid.
    build(
        1,
        unsafe { slot.pointer.read() },
        unsafe { other.read() }, // reported
    );
    // SAFETY: both pointers come from live references, so they are valid.
    build(
        1,
        unsafe { slot.pointer.read() }, unsafe { other.read() }, // reported
    );
    slot
        .cell
        .with(|cell| unsafe { cell.read() }) // reported
}
"#,
            ),
        ],
    );
}

#[test]
fn commented_code_reports_once_per_snippet_and_not_as_an_illustration() {
    let source = "fn probe() {}\n\n// let first = 1;\n// let second = compute(first);\n// store(second);\n\n// The macro expands to:\n// let value = compute(state);\n\n// let value = compute(state);\n//             ^^^^^^^ the call\n\n// This was:\n// let value = compute(state);\n\n// See https://example.com/flags.h\n// const NO_FOLLOW: u32 = 1;\n\n// Commented out until the server is ready:\n// let value = compute(state);\n";
    assert_eq!(
        flagged("docs.commented-out-code", &[("src/notes.rs", source)]),
        [
            ("src/notes.rs".to_string(), 3),
            ("src/notes.rs".to_string(), 14),
            ("src/notes.rs".to_string(), 17),
            ("src/notes.rs".to_string(), 20)
        ]
    );
}

#[test]
fn a_comment_beside_ignore_gives_its_reason() {
    assert_marked_lines_report(
        "test-quality.ignored-without-reason",
        &[(
            "tests/slow.rs",
            r#"#[test]
#[ignore] // needs network access
fn downloads() { assert_eq!(1 + 1, 2); }

#[test]
#[ignore] //~ ignore_without_reason
fn annotated() { assert_eq!(1 + 1, 2); } // reported

#[test]
#[ignore]
fn bare() { assert_eq!(1 + 1, 2); } // reported
"#,
        )],
    );
}

#[test]
fn an_unreachable_line_after_an_expected_panic_is_not_a_trivial_assertion() {
    assert_marked_lines_report(
        "test-quality.trivial-assertion",
        &[(
            "tests/panics.rs",
            r#"#[test]
#[should_panic(expected = "outside the root")]
fn rejects() {
    resolve("/elsewhere");
    assert!(false);
}

#[test]
fn trivial() { // reported
    assert!(true);
}

#[test]
fn explains() { // reported
    // Without #[should_panic], this always fails.
    assert!(false);
}
"#,
        )],
    );
}

#[test]
fn a_duplicated_dependency_chain_reports_where_it_starts() {
    let package = |name: &str, version: &str, needs: &str| {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\ndependencies = [{needs}]\n\n"
        )
    };
    let mut lock = package(
        "app",
        "1.0.0",
        "\"sys 1.0.0\", \"sys 2.0.0\", \"sys 3.0.0\"",
    );
    for version in ["1.0.0", "2.0.0", "3.0.0"] {
        lock += &package("sys", version, &format!("\"targets {version}\""));
        lock += &package("targets", version, "");
    }
    let lock = format!("version = 3\n\n{lock}");
    // Only `sys` reports: aligning it leaves one version of `targets`.
    assert_eq!(
        flagged(
            "dependency.duplicate-locked-version",
            &[("Cargo.lock", &lock)]
        ),
        [("Cargo.lock".to_string(), 9)]
    );
}

#[test]
fn only_a_fixed_pattern_can_move_out_of_the_loop() {
    assert_marked_lines_report(
        "performance.regex-in-loop",
        &[(
            "src/patterns.rs",
            r#"fn from_input(patterns: &[String]) {
    for pattern in patterns { Regex::new(pattern).ok(); }
}
fn fixed(lines: &[String]) { // reported
    for line in lines { Regex::new("^a+$").ok(); }
}
fn constant(lines: &[String]) { // reported
    for line in lines { Regex::new(patterns::LINE).ok(); }
}
fn fixed_on_the_next_line(lines: &[String]) { // reported
    for line in lines {
        Regex::new(
            r"^a+$",
        ).ok();
    }
}
fn from_input_on_the_next_line(patterns: &[String]) {
    for pattern in patterns {
        Regex::new(
            pattern,
        ).ok();
    }
}
"#,
        )],
    );
}

#[test]
fn every_common_spelling_of_a_disabled_tls_check_reports() {
    assert_marked_lines_report(
        "security.tls-verification-disabled",
        &[
            (
                "src/client.rs",
                r#"fn clients(test_mode: bool, connector: Connector) {
    let accept = true;
    reqwest::Client::builder().danger_accept_invalid_hostnames(true); // reported
    reqwest::Client::builder().tls_danger_accept_invalid_certs(true); // reported
    TlsParameters::builder(host).dangerous_accept_invalid_certs(accept); // reported
    TlsConfig::builder().disable_verification(true); // reported
    connector.set_verify_hostname(false); // reported
    connector.set_verify_hostname(true);
    reqwest::Client::builder().danger_accept_invalid_hostnames(false);
    reqwest::Client::builder().danger_accept_invalid_hostnames(test_mode);
}
"#,
            ),
            (
                "src/archive.rs",
                "fn faster(archive: &mut Archive) { archive.disable_verification(true); }\n",
            ),
            (
                "src/download.rs",
                r#"fn client() {
    let disable_verification = true;
    reqwest::Client::builder().danger_accept_invalid_certs(disable_verification); // reported
}
"#,
            ),
        ],
    );
}

#[test]
fn a_test_macro_and_a_macro_in_a_test_module_are_test_code() {
    assert_marked_lines_report(
        "waste.unwrap-expect",
        &[(
            "src/numbers.rs",
            r#"macro_rules! shipped {
    ($text:expr) => { $text.parse::<u32>().unwrap() }; // reported
}

#[cfg(test)]
macro_rules! checked {
    ($text:expr) => { $text.parse::<u32>().unwrap() };
}

mod parts {
    #[cfg(test)]
    mod tests {
        macro_rules! case {
            ($text:expr) => { $text.parse::<u32>().unwrap() };
        }
    }

    macro_rules! also_shipped {
        ($text:expr) => { $text.parse::<u32>().unwrap() }; // reported
    }
}
"#,
        )],
    );
}

/// Each iterator below stands inside the callback of the one around it. Reading every callback again at each level would take minutes.
#[test]
fn nested_iterators_are_read_quickly() {
    for (before, after, expected) in [
        ("let pending = (0..1).map(|_| {", "});", 0),
        ("let total = (0..1).map(|_| {", "}).count();", 1),
        ("let pending = (0..1).map(|_| async {", "});", 1),
        ("let pending = (0..1).map(async |_| {", "});", 1),
        ("let pending = (0..1).map({", "check });", 1),
    ] {
        let source = format!(
            "async fn run() {{ {}std::thread::sleep(LIMIT);{} }}\n",
            before.repeat(26),
            after.repeat(26)
        );
        let started = std::time::Instant::now();
        let reported = flagged(
            "concurrency.blocking-call-in-async",
            &[("src/nested.rs", source.as_str())],
        );
        assert_eq!(reported.len(), expected, "{before}");
        assert!(started.elapsed().as_secs() < 20, "{before}");
    }
}

#[test]
fn a_blocking_call_reports_however_the_async_function_writes_it() {
    assert_marked_lines_report(
        "concurrency.blocking-call-in-async",
        &[
            (
                "src/short.rs",
                r#"use std::fs::{self, File};
use std::process::Command;
use std::thread::sleep as pause;
use tokio::net::TcpStream;

async fn through_the_module() { // reported
    fs::remove_file("a").ok();
}
async fn through_the_type() { // reported
    File::open("a").ok();
}
async fn under_another_name() { // reported
    pause(std::time::Duration::from_secs(1));
}
async fn waits_for_the_command() { // reported
    Command::new("git").arg("status").output().ok();
}
async fn waits_for_the_child() { // reported
    Command::new("git").pre_exec(|| { prepare(); Ok(()) }).spawn().unwrap().wait().ok();
}
async fn waits_in_a_later_statement() { // reported
    let mut command = Command::new("git");
    command.arg("status");
    let output = command.output();
}
async fn hands_the_command_over() {
    let command = Command::new("git");
    let mut command: tokio::process::Command = command.into();
    command.status().await.ok();
}
async fn only_starts_the_command(client: &Client) -> u16 {
    if Command::new("git").arg("status").spawn().is_ok() {
        return client.get("a").await.status();
    }
    0
}
async fn from_another_library(reader: &mut Reader) {
    tokio::fs::read("a").await.ok();
    async_std::fs::read("a").await.ok();
    TcpStream::connect("a:1").await.ok();
    reader.pause();
}
async fn on_its_own_thread() {
    std::thread::Builder::new().spawn(move || fs::read("a")).ok();
}
async fn on_a_thread_pool(pool: &Pool, path: &Path) {
    web::block(|| fs::read("a")).await.ok();
    thread::spawn::<_, ()>(move || drop(File::create("a")));
    pool.execute(Box::new(move || fs::create_dir_all("a").ok()));
    extract_with_blocking_decoder(path, move |path| fs::create_dir_all(path)).await;
}
async fn called_on_the_spot(paths: &[PathBuf]) { // reported
    paths.iter().for_each(|path| drop(fs::remove_file(path)));
}
async fn leaves_an_iterator_lazy(paths: &[PathBuf]) {
    let _pending = paths.iter().map(|path| fs::read(path));
}
async fn consumes_an_iterator(paths: &[PathBuf]) { // reported
    let _contents: Vec<_> = paths.iter().map(|path| fs::read(path)).collect();
}
async fn maps_an_option(path: Option<PathBuf>) { // reported
    let _contents = path.map(|path| fs::read(path));
}
async fn collects_a_named_iterator(paths: &[PathBuf]) { // reported
    let pending = paths.iter().map(|path| fs::read(path));
    let _contents: Vec<_> = pending.collect();
}
async fn drops_the_named_iterator(paths: &[PathBuf]) {
    let pending = paths.iter().map(|path| fs::read(path));
    let pending = paths.iter();
    let _contents: Vec<_> = pending.collect();
}
async fn maps_a_borrowed_option(path: Option<PathBuf>) { // reported
    let _contents = path.as_ref().map(|path| fs::read(path));
}
async fn handed_over_by_name(path: PathBuf) {
    fn load(path: &Path) -> Option<File> {
        File::open(path).ok()
    }
    let work = move || load(&path);
    spawn_blocking(work).await.ok();
}
async fn passes_the_result_on() { // reported
    non_blocking(File::create("a"));
}
async fn inside_a_macro() { // reported
    println!("{:?}", fs::read("a"));
}
async fn still_on_the_executor(tasks: &mut Tasks) { // reported
    tasks.spawn(async { fs::read("a") });
}
async fn on_the_executor_through_a_closure(tasks: &mut Tasks) { // reported
    tasks.spawn(|_| async move { fs::read("a") });
}
async fn on_the_executor_after_a_closure(tasks: &mut Tasks, limit: Option<u64>) { // reported
    tasks.spawn(async move {
        let delay = limit.map_or(10, |limit| limit * 2);
        pause(Duration::from_secs(delay));
    });
}
"#,
            ),
            (
                "src/two_sources.rs",
                r#"mod setup {
    use std::fs;
}
mod server {
    use tokio::fs;
    async fn load() {
        fs::read("a").await.ok();
    }
    async fn load_with_its_own_import() { // reported
        use std::fs;
        fs::read("a").ok();
    }
}
mod either {
    #[cfg(feature = "tokio")]
    use tokio::fs;
    #[cfg(not(feature = "tokio"))]
    use std::fs;
    async fn load() {
        fs::read("a");
    }
}
"#,
            ),
            (
                "src/own_names.rs",
                r#"mod fs;
#[cfg(test)]
use std::fs;
use std::fs::rename;

struct Store;
impl Store {
    async fn rename(&self) {
        tokio::fs::rename("a", "b").await.ok();
    }
}
async fn through_its_own_module() {
    fs::read("a").await;
}
async fn through_a_parameter(rename: impl Fn(&str, &str)) {
    rename("a", "b");
}
async fn through_a_closure() {
    let rename = |from| tokio::fs::rename(from, "b");
    rename("a").await.ok();
}
async fn after_an_inner_name() { // reported
    paths().for_each(|rename| rename("a", "b"));
    rename("a", "b").ok();
}
async fn after_the_names_of_a_branch(name: Option<&str>) { // reported
    if let Some(rename) = name {
        show(rename);
    }
    rename("a", "b").ok();
}
async fn after_the_names_of_an_arm_or_a_loop(names: Vec<&str>) { // reported
    for rename in names {
        match rename {
            rename => show(rename),
        }
    }
    rename("a", "b").ok();
}
async fn before_the_name_of_its_result() { // reported
    if let Ok(rename) = rename("a", "b") {
        show(rename);
    }
}
async fn through_the_name_of_a_branch(callback: Option<fn(&str, &str)>) {
    if let Some(rename) = callback {
        rename("a", "b");
    }
}
async fn imports_for_another_thread() {
    use std::fs::read_to_string;
    spawn_blocking(|| read_to_string("a")).await.ok();
}
async fn imports_for_itself() { // reported
    use std::fs::read_to_string as text_of;
    text_of("a").ok();
}

#[cfg(test)]
mod tests {
    use std::fs;
}
"#,
            ),
        ],
    );
}

#[test]
fn a_disabled_call_or_macro_is_commented_out_code() {
    assert_marked_lines_report(
        "docs.commented-out-code",
        &[(
            "src/notes.rs",
            r#"fn probe() {}

// println!("total = {total}"); // reported

// store.save(&total); // reported

// decode::<u32>(&total); // reported

// info!(user = %id, "saved"); // reported

// total = first + second;

// totals[0] += 1;

// store.save(&first); // reported
// store.count = $count;
// store.save(&second);

// When this moves on the caller sees the same as with, i.e.
// store.save(&total);

// memset(&state, 0, sizeof(struct state));

// add! {} - 1;

// This expands to:
//     counter += 1;
//     store.save(counter);

// Calling
//     add!(1);
// expands to:
//     let sum = 1;

// Call flush(); before you close the store.

// TODO(someone);
"#,
        )],
    );
}

#[test]
fn documentation_rules_read_the_methods_that_a_trait_declares() {
    let files = [(
        "src/store.rs",
        r#"/// Keeps texts under a name.
pub trait Store {
    /// Loads the text saved under a name.
    ///
    /// `name` is the key.
    /// Returns the text, or `None` when nothing was saved.
    fn load(&self, name: &str) -> Option<String>;

    fn save(&mut self, name: &str);

    /// Removes a text. Returns unit.
    fn remove(&mut self, name: &str);

    /// Counts the texts, for example to show a progress bar.
    fn count(&self) -> usize;

    /// Writes everything to disk.
    ///
    /// Returns nothing.
    fn flush(&mut self) -> Result<(), String>;

    /// Drops the lock. Returns unit.
    unsafe fn unlock(&self);

    /// Returns the only text.
    fn only(&self) -> String {
        self.load("only").unwrap()
    }
}

#[cfg(test)]
mod tests {
    /// Stands in for a store.
    pub trait Fake {
        fn undocumented(&self, name: &str) -> u32;
    }
}
"#,
    )];
    let [(path, source)] = files;
    let loaded_by_tests = [
        ("src/lib.rs", "//! Probe.\n#[cfg(test)]\nmod store;\n"),
        (path, source),
    ];
    let gated = source.replacen("pub trait Store", "#[cfg(test)]\npub trait Store", 1);
    for (rule, line) in [
        ("docs.missing-public-doc", 9),
        ("docs.missing-param-doc", 12),
        ("docs.missing-return-doc", 15),
        ("docs.missing-errors-section", 20),
        ("docs.missing-safety-section", 23),
        ("docs.missing-panics-section", 26),
    ] {
        assert_eq!(
            flagged(rule, &files),
            [("src/store.rs".to_string(), line)],
            "{rule}"
        );
        assert!(flagged(rule, &loaded_by_tests).is_empty(), "{rule}");
        assert!(flagged(rule, &[(path, &gated)]).is_empty(), "{rule}");
    }
}
