//! Check the findings developers see for Rust documentation, runtime panics and trait signatures.
//!
//! Small source examples distinguish code that can run at runtime from declarations or expressions checked at compile time.
//! The assertions check the reported symbols and locations so a warning on the wrong method also fails the test.

use super::*;

/// Analyse `source` with the default rules so related checks can be compared on the same example.
///
/// Returns the reported symbol and line of each finding for `rule`, in report order.
fn rule_locations(source: &str, rule: &str) -> Vec<(Option<String>, Option<usize>)> {
    analyse_rustdoc_source(source)
        .findings
        .into_iter()
        .filter(|f| f.rule_id == rule)
        .map(|f| (f.symbol, f.line))
        .collect()
}

/// A caller needs to know what has finished at Ok(()), even when the error case is already documented.
#[test]
fn return_repairs_distinguish_values_completion_and_divergence() {
    let _guard = analysis_lock();
    let report = analyse_rustdoc_source(RETURN_SHAPES);
    let advice = |symbol: &str| {
        report
            .findings
            .iter()
            .find(|finding| {
                finding.rule_id == "docs.missing-return-doc"
                    && finding.symbol.as_deref() == Some(symbol)
            })
            .and_then(|finding| finding.remediation.as_deref())
            .expect("each missing result needs advice")
    };

    assert!(advice("count_items").contains("callers receive"));
    assert!(advice("load_text").contains("`Ok`"));
    assert!(advice("save_text").contains("`Ok(())`"));
    assert!(!advice("save_text").contains("# Errors"));
    for name in ["unit_return", "implicit_unit_return"] {
        assert!(advice(name).contains("returns unit"));
        assert!(advice(name).contains("what the call does"));
    }
    assert!(advice("never_return").contains("never returns"));

    let repaired = RETURN_SHAPES.replace(
        "/// Saves `text` to the output file.",
        "/// Returns `Ok(())` once `text` has been written to `out.txt`.",
    );
    let report = analyse_rustdoc_source(&repaired);
    assert!(!report.findings.iter().any(|finding| {
        finding.symbol.as_deref() == Some("save_text") && finding.rule_id.starts_with("docs.")
    }));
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
        rule_locations(source, "docs.missing-errors-section"),
        [(Some("real".into()), Some(6))]
    );
}

#[test]
fn m37_const_and_static_unwraps_leave_runtime_calls_on_the_same_line_visible() {
    let _guard = analysis_lock();
    let source = "/// Returns the widths.\npub fn widths() -> usize {\n    const ONE: usize = Some(1).unwrap();\n    static TWO: usize = Some(2).expect(\"two\");\n    ONE + TWO\n}\n/// Returns the other width.\npub const fn width() -> usize {\n    const ONE: usize = Some(1).unwrap(); Some(ONE).unwrap()\n}";
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [(Some("width".into()), Some(8))]
    );
    assert_eq!(
        rule_locations(source, "waste.unwrap-expect"),
        [(None, Some(9))]
    );
}

/// An unwrap in an inline const is compile-time work. The two methods declared in a const initializer can still panic at runtime.
#[test]
fn panic_rules_distinguish_inline_const_from_nested_methods() {
    let _guard = analysis_lock();
    let source = "fn width() { let _ = const { Some(1).unwrap() }; }\nconst _: () = {\n struct S; impl S { fn run() { None::<u8>.unwrap(); } }\n trait T { fn run() { None::<u8>.unwrap(); } }\n};";
    assert_eq!(
        rule_locations(source, "waste.unwrap-expect"),
        [(None, Some(3)), (None, Some(4))]
    );
}

#[test]
fn panic_checks_share_parser_offsets_and_runtime_unwrap_exceptions() {
    let _guard = analysis_lock();
    let source = "\u{feff}#!/usr/bin/env -S rust-script\n/// Creates a C string.\npub fn literal() {\n    const FIXED: u32 = Some(3).unwrap(); let _ = std::ffi::CString::new(\"ok\").unwrap();\n}\n/// Checks a value.\npub fn verify(ok: bool) { assert!(ok); }";
    assert!(rule_locations(source, "waste.unwrap-expect").is_empty());
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [
            (Some("literal".into()), Some(3)),
            (Some("verify".into()), Some(7))
        ]
    );
}

/// Declaring a local check does not run it. Calling it, even before the local function's declaration, exposes the panic to callers.
#[test]
fn panic_docs_distinguish_unused_local_checks_from_calls() {
    let _guard = analysis_lock();
    let source = r#"/// Displays the available quantity.
pub fn display(quantity: usize) {
    fn validate() { panic!("invalid quantity"); }
    let later = || assert!(quantity > 0);
    // Neither validate() nor later() runs here.
    let _ = "later()";
}
/// Checks the available quantity.
pub fn check(quantity: usize) { let validate = || assert!(quantity > 0); validate(); }
/// Checks a stored value.
pub fn load() { validate(); fn validate() { panic!("missing value"); } }
"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [
            (Some("check".into()), Some(9)),
            (Some("load".into()), Some(11))
        ]
    );
}

/// An imported macro can refer to a local function. A private sibling macro cannot.
#[test]
fn panic_docs_follow_macro_use_modules() {
    let _guard = analysis_lock();
    let source = r#"#[macro_use]
mod macros { macro_rules! invoke { () => { check() }; } }
/// Validate the order.
pub fn validate() {
    fn check() { panic!("invalid order"); }
    invoke!();
}
"#;
    let rule = "docs.missing-panics-section";
    assert_eq!(
        rule_locations(source, rule),
        [(Some("validate".into()), Some(4))]
    );
    let private = source.replace("#[macro_use]", "macro_rules! invoke { () => { () }; }");
    assert!(rule_locations(&private, rule).is_empty());
}

/// A local macro can shadow a bare call. A crate path must still reach the exported macro and its call to `check`. Returns unit.
#[test]
fn panic_docs_follow_exported_macros() {
    let _guard = analysis_lock();
    let source = r#"/// Check the order.
pub fn before() { fn check() { panic!("invalid order"); } invoke!(); }
mod macros { #[macro_export] macro_rules! invoke { () => { check() }; } }
/// Validate the order.
pub fn validate() { fn check() { panic!("invalid order"); } crate::invoke!(); }
macro_rules! invoke { () => { () }; }
macro_rules! wrapper { () => { $crate::invoke!() }; }
/// Process the order.
pub fn process() { fn check() { panic!("invalid order"); } wrapper!(); }
/// Store the order.
pub fn store() { fn check() { panic!("unused"); } invoke!(); }
/// Check the crate root through self.
pub fn direct() { fn check() { panic!("invalid order"); } self::invoke!(); }
pub mod child {
    /// Check the parent module.
    pub fn parent() { fn check() { panic!("invalid order"); } super::invoke!(); }
    pub mod nested {
        /// Check the crate root through both ancestors.
        pub fn ancestor() { fn check() { panic!("invalid order"); } super::super::invoke!(); }
    }
}
"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [
            (Some("before".into()), Some(2)),
            (Some("validate".into()), Some(5)),
            (Some("process".into()), Some(9)),
            (Some("direct".into()), Some(13)),
            (Some("parent".into()), Some(16)),
            (Some("ancestor".into()), Some(19)),
        ]
    );
}

/// A child module can import a crate export under its original name or an alias, even after a call.
#[test]
fn panic_docs_follow_imports_of_exported_macros() {
    let _guard = analysis_lock();
    let source = r#"mod macros { #[macro_export] macro_rules! invoke { () => { check() }; } }
pub mod child {
    /// Call the imported macro.
    pub fn imported() { fn check() { panic!("invalid"); } invoke!(); }
    use crate::invoke;
    /// Call a block-local alias.
    pub fn aliased() { use crate::invoke as run; fn check() { panic!("invalid"); } run!(); }
    /// A local macro shadows the import.
    pub fn shadow() { macro_rules! invoke { () => {} } fn check() { panic!("unused"); } invoke!(); }
}
pub mod glob {
    use crate::*;
    /// Call the exported macro through a glob.
    pub fn order() { fn check() { panic!("invalid"); } invoke!(); }
    /// A local macro still takes precedence.
    pub fn shadow() { macro_rules! invoke { () => {} } fn check() { panic!("unused"); } invoke!(); }
    /// An explicit alias takes precedence over a later glob.
    pub fn alias() { use crate::noop as invoke; use crate::*; fn check() { panic!("unused"); } invoke!(); }
}
mod other {
    #[macro_export] macro_rules! noop { () => { () }; }
}"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [
            (Some("imported".into()), Some(4)),
            (Some("aliased".into()), Some(7)),
            (Some("order".into()), Some(14)),
        ]
    );
}

/// Each call sees the latest macro in its scope, even when the local function it calls is declared later.
/// Leaving the nested module restores the outer definition.
#[test]
fn panic_docs_follow_only_the_visible_macro_definition() {
    let _guard = analysis_lock();
    let source = r#"#[macro_use]
mod first { macro_rules! invoke { () => { check() }; } }
mod nested {
    #[macro_use]
    mod second { macro_rules! invoke { () => { () }; } }
    /// Validate the order.
    pub fn validate() { fn check() { panic!("unused"); } invoke!(); }
}
/// Process the order.
pub fn process() { fn check() { panic!("invalid order"); } invoke!(); }
/// Send the order.
pub fn send() {
    invoke!();
    macro_rules! invoke { () => { () }; }
    invoke!();
    fn check() { panic!("invalid order"); }
}
/// Store the order.
pub fn store() {
    fn check() { panic!("unused"); }
    macro_rules! invoke { () => { () }; }
    invoke!();
}
/// Archive the order.
pub fn archive() {
    macro_rules! local { () => { check() }; }
    macro_rules! local { () => { () }; }
    local!();
    fn check() { panic!("unused"); }
}
"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [
            (Some("process".into()), Some(10)),
            (Some("send".into()), Some(12))
        ]
    );
}

/// A macro can call a local function by name. Reading a field with that name leaves the function unused.
#[test]
fn panic_docs_distinguish_macro_calls_from_field_reads() {
    let _guard = analysis_lock();
    let source = r#"macro_rules! invoke_check { () => { check() }; }
/// Validates the order.
pub fn validate() {
    fn check() { panic!("invalid order"); }
    invoke_check!();
}
pub struct Config { pub check: bool }
/// Reads the validation setting.
pub fn enabled(config: Config) -> bool {
    fn check() { panic!("unused"); }
    config.check
}
/// Builds the validation settings.
pub fn settings(invoke_check: u8) -> Config {
    fn check() { panic!("unused"); }
    println!("invoke_check!()");
    Config { check: invoke_check != 0 }
}
"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [(Some("validate".into()), Some(3))]
    );
}

/// A wrapper can reach a local function through a second macro. Recursive macro definitions must terminate the search.
#[test]
fn panic_docs_follow_macro_wrappers() {
    let _guard = analysis_lock();
    let source = r#"macro_rules! inner { () => { check() }; }
macro_rules! outer { () => { inner!() }; }
macro_rules! count { () => {}; ($n:tt) => { count!() }; }
/// Validates the order.
pub fn validate() {
    fn check() { panic!("invalid order"); }
    outer!();
}
/// Counts orders.
pub fn count_orders() {
    fn check() { panic!("unused"); }
    count!(1);
}
"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [(Some("validate".into()), Some(5))]
    );
}

/// Skipping a local check must leave the next panic visible, even on the same line.
#[test]
fn panic_docs_name_the_first_operation_that_can_run() {
    let _guard = analysis_lock();
    let report = analyse_rustdoc_source(
        "/// Reads the quantity.\npub fn read(n: Option<u8>) -> u8 { let _ = || panic!(); n.expect(\"missing quantity\") }",
    );
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "docs.missing-panics-section")
        .expect("the caller can still reach expect");
    assert!(finding.message.contains("`expect`"), "{}", finding.message);
}

/// Passing a closure to another function can run it. The separate unwrap check still inspects unused closures.
#[test]
fn panic_docs_keep_callbacks_and_leave_unwrap_checks_alone() {
    let _guard = analysis_lock();
    let source = r#"/// Checks each quantity.
pub fn check(values: &[usize]) {
    let validate = |v: &usize| assert!(*v > 0);
    values.iter().for_each(validate);
}
/// Stores a deferred check.
pub fn display(value: Option<usize>) { let _later = || value.unwrap(); }
/// Runs the configured check.
pub fn run() {
    fn fail() { panic!("failed"); }
    const CHECK: fn() = fail;
    CHECK();
}
"#;
    assert_eq!(
        rule_locations(source, "docs.missing-panics-section"),
        [
            (Some("check".into()), Some(2)),
            (Some("run".into()), Some(9))
        ]
    );
    assert_eq!(
        rule_locations(source, "waste.unwrap-expect"),
        [(None, Some(7))]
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
        rule_locations(&source, "size.parameter-count"),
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
