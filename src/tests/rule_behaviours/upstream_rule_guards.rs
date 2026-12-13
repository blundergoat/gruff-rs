//! Check the findings developers see for Rust documentation, runtime panics and trait signatures.
//!
//! Small source examples distinguish code that can run at runtime from declarations or expressions checked at compile time.
//! The assertions check the reported symbols and locations so a warning on the wrong method also fails the test.

use super::*;

/// Analyse `source` with the Rust documentation checks.
///
/// Returns the reported symbol and line of each finding for `rule`, in report order.
fn m37_locations(source: &str, rule: &str) -> Vec<(Option<String>, Option<usize>)> {
    analyse_rustdoc_source(source)
        .findings
        .into_iter()
        .filter(|f| f.rule_id == rule)
        .map(|f| (f.symbol, f.line))
        .collect()
}

/// Check that rustdoc guidance asks only about success values or errors the function can actually produce.
#[test]
fn unit_and_uninhabited_results_keep_accurate_documentation_requests() {
    let _guard = analysis_lock();
    let source = "/// Returns `()`.\npub fn documented_unit() {}\n/// Reports an error.\npub fn no_success() -> Result<!, u8> { Err(1) }\npub fn safe() -> Result<u8, std::convert::Infallible> { Ok(1) }";
    let report = analyse_rustdoc_source(source);
    assert!(!report
        .findings
        .iter()
        .any(|finding| finding.rule_id == "docs.missing-return-doc"));
    let undocumented = report
        .findings
        .iter()
        .find(|finding| {
            finding.rule_id == "docs.missing-public-doc"
                && finding.symbol.as_deref() == Some("safe")
        })
        .expect("missing documentation");
    assert!(!undocumented.message.contains("when it returns an error"));
}

#[test]
fn m37_infallible_errors_keep_real_and_single_argument_results() {
    let _guard = analysis_lock();
    let source = "/// Reads the value.\npub fn never() -> Result<(), !> { Ok(()) }\n/// Reads the value.\npub fn empty() -> Result<(), std::convert::Infallible> { Ok(()) }\n/// Reads the value.\npub async fn real() -> std::io::Result<()> { Ok(()) }\n";
    assert_eq!(
        m37_locations(source, "docs.missing-errors-section"),
        [(Some("real".into()), Some(6))]
    );
}

#[test]
fn m37_const_and_static_unwraps_leave_runtime_calls_on_the_same_line_visible() {
    let _guard = analysis_lock();
    let source = "/// Returns the widths.\npub fn widths() -> usize {\n    const ONE: usize = Some(1).unwrap();\n    static TWO: usize = Some(2).expect(\"two\");\n    ONE + TWO\n}\n/// Returns the other width.\npub const fn width() -> usize {\n    const ONE: usize = Some(1).unwrap(); Some(ONE).unwrap()\n}";
    assert_eq!(
        m37_locations(source, "docs.missing-panics-section"),
        [(Some("width".into()), Some(8))]
    );
    assert_eq!(
        m37_locations(source, "waste.unwrap-expect"),
        [(None, Some(9))]
    );
}

/// An unwrap in an inline const is compile-time work. The two methods declared in a const initializer can still panic at runtime.
#[test]
fn panic_rules_distinguish_inline_const_from_nested_methods() {
    let _guard = analysis_lock();
    let source = "fn width() { let _ = const { Some(1).unwrap() }; }\nconst _: () = {\n struct S; impl S { fn run() { None::<u8>.unwrap(); } }\n trait T { fn run() { None::<u8>.unwrap(); } }\n};";
    assert_eq!(
        m37_locations(source, "waste.unwrap-expect"),
        [(None, Some(3)), (None, Some(4))]
    );
}

#[test]
fn panic_checks_share_parser_offsets_and_runtime_unwrap_exceptions() {
    let _guard = analysis_lock();
    let source = "\u{feff}#!/usr/bin/env -S rust-script\n/// Creates a C string.\npub fn literal() {\n    const FIXED: u32 = Some(3).unwrap(); let _ = std::ffi::CString::new(\"ok\").unwrap();\n}\n/// Checks a value.\npub fn verify(ok: bool) { assert!(ok); }";
    assert!(m37_locations(source, "waste.unwrap-expect").is_empty());
    assert_eq!(
        m37_locations(source, "docs.missing-panics-section"),
        [
            (Some("literal".into()), Some(3)),
            (Some("verify".into()), Some(7))
        ]
    );
}

#[test]
fn m37_panic_messages_name_the_operation_in_each_function() {
    let _guard = analysis_lock();
    let source = "/// Checks input.\npub fn verify(v: Result<u8, u8>) { v.unwrap_err(); }\n/// Checks input.\npub fn check(v: Result<u8,u8>) { v.expect_err(\"failure\"); }\n/// Checks equality.\npub fn eq(x: u8) { assert_eq!(x, 2); }\n/// Checks inequality.\npub fn ne(x: u8) { assert_ne!(x, 0); }\n/// Checks input.\npub fn positive(x: u8) { assert!(x > 0); }\n/// Checks input in debug builds.\npub fn debug(x: u8) { debug_assert!(x > 0); }";
    let report = analyse_rustdoc_source(source);
    let results: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "docs.missing-panics-section")
        .collect();
    assert_eq!(results.len(), 5);
    for (symbol, operation) in [
        ("verify", "unwrap_err"),
        ("check", "expect_err"),
        ("eq", "assert_eq!"),
        ("ne", "assert_ne!"),
        ("positive", "assert!"),
    ] {
        assert!(
            results
                .iter()
                .any(|f| f.symbol.as_deref() == Some(symbol) && f.message.contains(operation)),
            "{symbol}: {operation}"
        );
    }
}

#[test]
fn m37_long_signatures_belong_to_trait_declarations_and_inherent_methods() {
    let _guard = analysis_lock();
    let args = "&self, a:u8,b:u8,c:u8,d:u8,e:u8,f:u8,g:u8,h:u8";
    let source = format!("trait Draw {{\n fn draw({args});\n fn default_draw({args}) {{}}\n}}\nstruct Canvas;\nimpl Draw for Canvas {{\n fn draw({args}) {{}}\n fn default_draw({args}) {{}}\n}}\nimpl Canvas {{\n fn own({args}) {{}}\n}}\n");
    assert_eq!(
        m37_locations(&source, "size.parameter-count"),
        [
            (Some("draw".into()), Some(2)),
            (Some("default_draw".into()), Some(3)),
            (Some("own".into()), Some(11))
        ]
    );
}

#[test]
fn m37_plain_comments_prompt_conversion_only_on_adjacent_public_items() {
    let _guard = analysis_lock();
    let source = "// Computes a width.\npub fn width() {}\n// Stores a value.\npub struct Value;\n// Separate note.\n\npub struct Other;\n// Internals.\nfn private() {}";
    let report = analyse_rustdoc_source(source);
    let converted: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.rule_id == "docs.missing-public-doc"
                && f.message.contains("`//`")
                && f.message.contains("`///`")
        })
        .filter_map(|f| f.symbol.as_deref())
        .collect();
    assert_eq!(converted, ["width", "Value"]);
}
