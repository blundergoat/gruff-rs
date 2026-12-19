//! Function documentation rules share one parser-attached outer-rustdoc source.
//! Public API scans use the same normalized `///` or `/** */` text for presence,
//! required sections, parameter descriptions, and return-value descriptions.

use super::*;
use std::borrow::Cow;

pub(crate) static UNSAFE_FN_SIGNATURE_REGEX: OnceLock<Regex> = OnceLock::new();

/// Report a public function, or any non-test function under the rule's `everyCallable` switch, that has no attached outer rustdoc.
///
/// `block` is the parsed function to check and `file` is the source file the finding points at.
/// `config` supplies the rule's `everyCallable` switch, which widens scope past externally public functions.
/// The finding, appended to `findings`, asks for an intent line and for whatever parameters, return value and errors the fn has.
/// Returns unit.
pub(crate) fn analyse_public_function_doc(
    file: &SourceFile,
    block: &FunctionBlock,
    config: &Config,
    findings: &mut Vec<Finding>,
) {
    let docs = function_doc_text(block);
    let every_callable = is_every_callable(config, "docs.missing-public-doc");

    // Public functions without supported attached rustdoc need an intent description; with
    // `everyCallable` on, so does every other function outside test code.
    let in_scope = is_documentable_block(block, every_callable);
    if in_scope && !docs.is_present() {
        findings.push(block_finding_with_extras(
            BlockFindingDescriptor {
                rule_id: "docs.missing-public-doc",
                message: format!(
                    "{} `{}` needs a brief intent description above its signature (one plain-English line, not a restatement of the type signature).{}",
                    callable_label(block),
                    block.name,
                    missing_doc_contract_request(block)
                ),
                file,
                block,
                severity: Severity::Advisory,
                pillar: Pillar::Documentation,
            },
            BlockFindingExtras {
                confidence: Confidence::High,
                remediation: Some(
                    "Add concise outer rustdoc above the function (`/// Description.` or `/** Description. */`). This rule wants content, not boilerplate - if your project policy is 'no comments', that policy is about avoiding comments that restate code, not about removing documentation. The description should answer 'what is this for, what does it return at the edge values, what must the caller satisfy'."
                        .to_string(),
                ),
                metadata: json!({}),
            },
        ));
    }
}

/// Report an externally public function returning a syntactic `Result<...>` whose rustdoc, if any, has no `# Errors` or `## Errors` section.
///
/// A `Result` behind a type alias is not detected by design; see `fn returns_result`.
///
/// `block` is the parsed function, `file` is the source file the finding points at, and the finding is appended to `findings`.
/// It also stays quiet for a `### Errors` heading or for error prose such as `fails if` or `returns an error`.
/// Returns unit.
pub(crate) fn analyse_missing_errors_section(
    file: &SourceFile,
    block: &FunctionBlock,
    findings: &mut Vec<Finding>,
) {
    if !block.is_externally_public || !block.returns_result || block.infallible_error {
        return;
    }
    let docs = function_doc_text(block);
    if docs.contains_section("Errors") || docs.has_error_contract_prose() {
        return;
    }
    findings.push(block_finding_with_extras(
        BlockFindingDescriptor {
            rule_id: "docs.missing-errors-section",
            message: format!(
                "Public function `{}` returns Result; its rustdoc needs a `# Errors` section describing when each Err variant fires.",
                block.name
            ),
            file,
            block,
            severity: Severity::Advisory,
            pillar: Pillar::Documentation,
        },
        BlockFindingExtras {
            confidence: Confidence::High,
            remediation: Some(
                "Add a `# Errors` section explaining the conditions that produce each Err (input validation, IO failure, resource exhaustion, etc.). The rule wants content, not boilerplate - each entry should answer 'what triggers this error and what should the caller do about it'."
                    .to_string(),
            ),
            metadata: json!({}),
        },
    ));
}

/// Use the parsed file `ast` to exclude unused local functions and closures from the enclosing function's panic contract.
/// Look up names in `references`, which includes constant initializers.
/// Returns a copy of `runtime` with unused declarations blanked at their original byte offsets, or the original text if nothing changed.
pub(crate) fn panic_doc_source<'a>(
    runtime: &'a str,
    references: &str,
    ast: &syn::File,
) -> Cow<'a, str> {
    let mut source = PanicDocSource {
        code: Cow::Borrowed(runtime),
        references,
        macros: Vec::new(),
    };
    source.visit_file(ast);
    source.code
}

/// Keep a separate view for rustdoc because line checks still inspect unwraps inside unused closures.
struct PanicDocSource<'a, 'b> {
    code: Cow<'a, str>,
    references: &'b str,
    macros: Vec<(String, &'b str)>,
}

impl<'ast> Visit<'ast> for PanicDocSource<'_, '_> {
    /// Remember a `macro_rules!` definition in `item` so a later invocation can refer to a local function. Returns unit.
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if !item.mac.path.is_ident("macro_rules") {
            return;
        }
        let range = item.mac.delimiter.span().join().byte_range();
        if let (Some(name), Some(body)) = (&item.ident, self.references.get(range)) {
            self.macros.push((name.to_string(), body));
        }
    }

    /// Leave macros defined in `module` out of sibling modules. Returns unit.
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let inherited = self.macros.len();
        syn::visit::visit_item_mod(self, module);
        self.macros.truncate(inherited);
    }

    /// Blank unused declarations in `block` and check nested scopes in the remaining statements. Returns unit.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let inherited = self.macros.len();
        for statement in &block.stmts {
            if unused_local_callable(statement, block, self.references, &self.macros) {
                let range = statement.span().byte_range();
                if let Some(body) = self.code.get(range.clone()) {
                    let blank = " ".repeat(body.len());
                    self.code.to_mut().replace_range(range, &blank);
                }
            } else {
                self.visit_stmt(statement);
            }
        }
        self.macros.truncate(inherited);
    }
}

/// Returns true if masked `code` can refer to a callable named `name`.
/// Skip field access and explicit field keys. A range such as `..end` can still use a local value.
fn references_callable(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(start, _)| {
        if !is_word_boundary_match(code.as_bytes(), start, name.len()) {
            return false;
        }
        let before = code[..start].trim_end();
        let after = code[start + name.len()..].trim_start();
        let member = before.ends_with('.') && !before.ends_with("..");
        let field_key = after.starts_with(':') && !after.starts_with("::");
        !member && !field_key
    })
}

/// Returns true if `code` invokes a macro from `macros` whose body refers to the function `name`.
fn macro_calls_function(code: &str, name: &str, macros: &[(String, &str)]) -> bool {
    macros.iter().any(|(macro_name, body)| {
        code.match_indices(macro_name).any(|(start, _)| {
            let suffix = code[start + macro_name.len()..].trim_start();
            is_word_boundary_match(code.as_bytes(), start, macro_name.len())
                && suffix
                    .strip_prefix('!')
                    .is_some_and(|args| args.trim_start().starts_with(['(', '[', '{']))
        }) && references_callable(body, name)
    })
}

/// Returns true if `statement` declares a local function or closure with no other reference in `block`.
/// Search `references` with comments and strings masked. Even passing the name to another function can run the code.
/// A same-file definition in `macros` can name a function at its invocation site.
fn unused_local_callable(
    statement: &syn::Stmt,
    block: &syn::Block,
    references: &str,
    macros: &[(String, &str)],
) -> bool {
    let ident = match statement {
        syn::Stmt::Item(Item::Fn(function)) => &function.sig.ident,
        syn::Stmt::Local(local) => {
            let Some(init) = &local.init else {
                return false;
            };
            if !matches!(init.expr.as_ref(), syn::Expr::Closure(_)) {
                return false;
            }
            let pattern = match &local.pat {
                syn::Pat::Type(typed) => typed.pat.as_ref(),
                pattern => pattern,
            };
            match pattern {
                syn::Pat::Wild(_) => return true,
                syn::Pat::Ident(binding) if binding.subpat.is_none() => &binding.ident,
                _ => return false,
            }
        }
        _ => return false,
    };
    let name = ident.to_string();
    let name = name.strip_prefix("r#").unwrap_or(&name);
    let scope = block.brace_token.span.join().byte_range();
    let declaration = statement.span().byte_range();
    // Rust allows a local function call before its declaration. Keep the warning if either side cannot be checked.
    [scope.start..declaration.start, declaration.end..scope.end]
        .into_iter()
        .all(|range| {
            references.get(range).is_some_and(|code| {
                // Macro hygiene resolves local variables at the definition site, but functions at the call site.
                let used_by_macro = matches!(statement, syn::Stmt::Item(Item::Fn(_)))
                    && macro_calls_function(code, name, macros);
                !used_by_macro && !references_callable(code, name)
            })
        })
}

/// Report a public function that can panic but whose rustdoc has no `# Panics` section.
///
/// Runtime assertions, explicit panics and the panicking Option and Result methods count.
/// Only externally public, non-test functions are checked, so private helpers and test scaffolding stay quiet.
///
/// `block` is the parsed function, `runtime` the byte-aligned runtime code, and `file` the source file used for findings.
/// An empty rustdoc, a `Panics` heading or panic prose such as `panics if` also keeps it quiet; otherwise a finding is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_missing_panics_section(
    file: &SourceFile,
    block: &FunctionBlock,
    runtime: &str,
    findings: &mut Vec<Finding>,
) {
    if !block.is_externally_public || block.is_test || block.test_context {
        return;
    }
    if path_is_test_infrastructure(&file.display_path) {
        return;
    }
    let docs = function_doc_text(block);
    if docs.is_empty() || docs.contains_section("Panics") || docs.has_panic_contract_prose() {
        return;
    }
    let body = runtime.get(block.body_range.clone()).unwrap_or_default();
    if let Some(operation) = first_panic_operation(body) {
        findings.push(missing_panics_section_finding(file, block, &operation));
    }
}

/// Find the first supported panic operation in the function's masked runtime code.
///
/// `body` contains executable source. Returns the method or macro name to show the developer, or None.
fn first_panic_operation(body: &str) -> Option<String> {
    static PANIC_OPERATION: OnceLock<Regex> = OnceLock::new();
    let matched = static_regex(&PANIC_OPERATION, r"\b(panic|assert|assert_eq|assert_ne)\s*!\s*[({\[]|\.\s*(unwrap|expect|unwrap_err|expect_err)\s*\(").captures(body)?;
    matched
        .get(1)
        .map(|name| format!("{}!", name.as_str()))
        .or_else(|| matched.get(2).map(|name| name.as_str().to_owned()))
}

/// Build the `docs.missing-panics-section` advisory finding for a public function whose body can panic.
///
/// `file` and `block` locate the function. `operation` names the observed panic source.
/// Returns the finding with high confidence and a remediation asking for a `# Panics` section.
fn missing_panics_section_finding(
    file: &SourceFile,
    block: &FunctionBlock,
    operation: &str,
) -> Finding {
    block_finding_with_extras(
        BlockFindingDescriptor {
            rule_id: "docs.missing-panics-section",
            message: format!(
                "Public function `{}` calls `{operation}`, which can panic. Its rustdoc needs a `# Panics` section.",
                block.name
            ),
            file,
            block,
            severity: Severity::Advisory,
            pillar: Pillar::Documentation,
        },
        BlockFindingExtras {
            confidence: Confidence::High,
            remediation: Some(
                "Add a `# Panics` section describing the inputs or runtime states that cause the panic so callers can avoid them or wrap the call defensively. The rule wants content, not boilerplate - each entry should answer 'which input or state triggers the panic'."
                    .to_string(),
            ),
            metadata: json!({}),
        },
    )
}

/// Report a public `unsafe fn` whose rustdoc has no `# Safety` section explaining the caller's invariants.
///
/// Unsafety is read from the signature line in `block.body`, which includes the `fn` line and preceding attributes.
///
/// `block` is the parsed function and `file` is the source file the finding points at.
/// A `docs.missing-safety-section` warning is appended to `findings` unless the rustdoc has a `Safety` heading.
/// Returns unit.
pub(crate) fn analyse_missing_safety_section(
    file: &SourceFile,
    block: &FunctionBlock,
    findings: &mut Vec<Finding>,
) {
    if !block.is_externally_public {
        return;
    }
    let code = body_without_doc_comments(&block.body);
    let is_unsafe_fn =
        static_regex(&UNSAFE_FN_SIGNATURE_REGEX, r"\bunsafe\s+fn\s+").is_match(&code);
    if !is_unsafe_fn {
        return;
    }
    let docs = function_doc_text(block);
    if docs.contains_section("Safety") {
        return;
    }
    findings.push(block_finding_with_extras(
        BlockFindingDescriptor {
            rule_id: "docs.missing-safety-section",
            message: format!(
                "Public `unsafe fn` `{}` needs a `# Safety` rustdoc section listing the invariants the caller must uphold.",
                block.name
            ),
            file,
            block,
            severity: Severity::Warning,
            pillar: Pillar::Documentation,
        },
        BlockFindingExtras {
            confidence: Confidence::High,
            remediation: Some(
                "Add a `# Safety` section listing every invariant the caller must guarantee before calling this function (pointer validity, type provenance, thread state, lifetime of borrowed data, etc.). This is the API contract for unsafe code, not boilerplate - missing invariants here become real soundness bugs."
                    .to_string(),
            ),
            metadata: json!({}),
        },
    ));
}

/// Report a public function whose rustdoc does not mention each parameter by name; empty rustdoc and underscore-prefixed parameters are skipped.
///
/// With `everyCallable` on, every other function outside test code is checked too, bridge-macro fns included.
/// With it off, bridge-macro fns and a lone parameter whose rustdoc uses a contract keyword such as "path" are skipped.
///
/// `block` is the parsed function, `file` is the source file the finding points at, and `config` supplies the rule's `everyCallable` switch.
/// One finding naming every undocumented parameter is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_missing_param_doc(
    file: &SourceFile,
    block: &FunctionBlock,
    config: &Config,
    findings: &mut Vec<Finding>,
) {
    let every_callable = is_every_callable(config, "docs.missing-param-doc");
    if !is_documentable_block(block, every_callable) || is_skipped_bridge(block, every_callable) {
        return;
    }
    if block.param_count == 0 {
        return;
    }
    let docs = function_doc_text(block);
    if docs.is_empty() {
        return;
    }
    let undocumented = collect_undocumented_params(&block.body, &docs, every_callable);
    if undocumented.is_empty() {
        return;
    }
    findings.push(missing_param_doc_finding(file, block, undocumented));
}

/// List the non-underscore parameters the rustdoc never names. While the rule's `everyCallable` switch,
/// carried by `every_callable`, is off, a lone parameter counts as documented when the rustdoc uses a
/// contract keyword (`has_single_parameter_contract_prose`).
///
/// `body` is the function source the parameter names are extracted from and `docs` is its attached rustdoc.
/// Returns the undocumented names in extraction order, empty when every name is mentioned or the lone-parameter exemption applies.
fn collect_undocumented_params(
    body: &str,
    docs: &DocCommentText,
    every_callable: bool,
) -> Vec<String> {
    let params: Vec<String> = extract_param_names(body)
        .into_iter()
        .filter(|name| !name.starts_with('_'))
        .collect();
    if !every_callable && params.len() == 1 && docs.has_single_parameter_contract_prose() {
        return Vec::new();
    }
    params
        .into_iter()
        .filter(|name| !docs.has_identifier_mention(name))
        .collect()
}

/// Build the `docs.missing-param-doc` advisory finding that names each parameter the rustdoc leaves out.
///
/// `file` and `block` are the source file and function the finding points at, and `undocumented` holds the parameter names to report.
/// Returns the finding with medium confidence, the names backticked in its message and listed under `undocumented` in its metadata.
fn missing_param_doc_finding(
    file: &SourceFile,
    block: &FunctionBlock,
    undocumented: Vec<String>,
) -> Finding {
    let noun = if undocumented.len() == 1 {
        "parameter"
    } else {
        "parameters"
    };
    block_finding_with_extras(
        BlockFindingDescriptor {
            rule_id: "docs.missing-param-doc",
            message: format!(
                "{} `{}` rustdoc does not mention {} {} by name.",
                callable_label(block),
                block.name,
                noun,
                backticked_name_list(&undocumented)
            ),
            file,
            block,
            severity: Severity::Advisory,
            pillar: Pillar::Documentation,
        },
        BlockFindingExtras {
            confidence: Confidence::Medium,
            remediation: Some(
                "Mention each parameter by name in the rustdoc - either in prose or in an `# Arguments` section. The mention should answer 'what does this value represent and what range/shape is the function expecting', not restate the type signature."
                    .to_string(),
            ),
            metadata: json!({ "undocumented": undocumented }),
        },
    )
}

/// Build the second sentence of the missing-doc message, asking the rustdoc only for what the fn has.
///
/// - It names each non-underscore parameter.
/// - It asks what the fn returns only for a return other than `()` or `!`; for a `Result`, only when its written success type is neither.
/// - It asks when the fn fails only when it returns a `Result`.
///
/// `block` is the function the message is about; its source supplies the parameter names and the signature.
/// Returns the sentence with a leading space so it can follow the first one, or an empty string when nothing is asked.
fn missing_doc_contract_request(block: &FunctionBlock) -> String {
    let params: Vec<String> = extract_param_names(&block.body)
        .into_iter()
        .filter(|name| !name.starts_with('_'))
        .collect();
    let signature = own_signature(&block.body);
    let output = signature
        .as_ref()
        .and_then(|signature| match &signature.output {
            syn::ReturnType::Type(_, output) => Some(output.as_ref().clone()),
            syn::ReturnType::Default => None,
        });
    let gives_value = match &output {
        Some(output) if block.returns_result => {
            result_success_type(output).is_some_and(|success| !is_empty_type(success))
        }
        Some(output) => !is_empty_type(output),
        None => false,
    };
    let mut wanted = Vec::new();
    if !params.is_empty() {
        let verb = if params.len() == 1 { "is" } else { "are" };
        wanted.push(format!("what {} {verb} for", backticked_name_list(&params)));
    }
    if gives_value {
        wanted.push("what it returns".to_string());
    }
    // Ask for an error explanation only when the result type admits an error.
    if block.returns_result && !block.infallible_error {
        wanted.push("when it returns an error".to_string());
    }
    match wanted.split_last() {
        None => String::new(),
        Some((last, [])) => format!(" Also say {last}."),
        Some((last, rest)) => format!(" Also say {} and {last}.", rest.join(", ")),
    }
}

/// Join `names` as code spans in an English list, such as "`a`, `b` and `c`".
///
/// Returns the joined list; a single name comes back as one code span and an empty `names` gives an empty string.
fn backticked_name_list(names: &[String]) -> String {
    let quoted: Vec<String> = names.iter().map(|name| format!("`{name}`")).collect();
    match quoted.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => quoted.concat(),
    }
}

/// Report a documented function outside test code whose rustdoc leaves its return undescribed.
///
/// By default only public functions with a value return other than a Result are checked.
/// `everyCallable` adds private and bridge functions, unit and diverging returns, and the success value of a Result.
///
/// `block` is the parsed function, `file` is the source file the finding points at, and `config` supplies the rule's `everyCallable` switch.
/// Returns unit after adding a finding to `findings` when the return remains undescribed.
pub(crate) fn analyse_missing_return_doc(
    file: &SourceFile,
    block: &FunctionBlock,
    config: &Config,
    findings: &mut Vec<Finding>,
) {
    let every_callable = is_every_callable(config, "docs.missing-return-doc");
    if !is_documentable_block(block, every_callable) || is_skipped_bridge(block, every_callable) {
        return;
    }
    let docs = function_doc_text(block);
    if docs.is_empty() {
        return;
    }
    let signature = own_signature(&block.body);
    let Some(kind) = return_doc_kind(block, signature.as_ref(), every_callable) else {
        return;
    };
    let documented = match kind {
        ReturnDocKind::Value => {
            // A constructor or builder returns the type its summary already describes.
            docs.has_returns_section()
                || signature.as_ref().is_some_and(is_constructor_or_builder)
                || has_described_return_value(block, signature.as_ref(), &docs.summary())
        }
        ReturnDocKind::Unit | ReturnDocKind::Never => {
            docs.contains_section("Returns")
                || describes_no_return(&docs.text, kind, block.returns_result)
        }
    };
    if !documented {
        findings.push(missing_return_doc_finding(file, block, kind));
    }
}

/// Accept the bounded summary forms that tell API readers what a function returns.
/// Other prose leaves the missing-description warning in place.
///
/// `summary` is the rustdoc summary sentence, `signature` the parsed signature, if any, and `block` supplies the fn name a getter is judged by.
/// Returns true when a return-stem, getter or conversion summary form matches, false otherwise.
fn has_described_return_value(
    block: &FunctionBlock,
    signature: Option<&syn::Signature>,
    summary: &str,
) -> bool {
    summary_has_return_stem(summary, signature)
        || is_getter_summary_naming_value(block, signature, summary)
        || is_conversion_summary_naming_return_value(summary, signature)
}

/// Parse the fn's own signature from its item text, so a nested fn, a `where` clause or an attribute's text is never read as this fn's shape.
///
/// `body` is the fn's item text; lines that start with `//` are dropped before it is parsed as an impl fn, then as a trait fn.
/// Returns the parsed signature, or `None` when neither form parses or its brackets nest past the parser limit.
fn own_signature(body: &str) -> Option<syn::Signature> {
    let code = body_without_doc_comments(body);
    crate::project::parse_rust_fragment::<syn::ImplItemFn>(&code)
        .map(|item| item.sig)
        .or_else(|_| {
            crate::project::parse_rust_fragment::<syn::TraitItemFn>(&code).map(|item| item.sig)
        })
        .ok()
}

/// The return contract a callable needs its rustdoc to explain: a value, unit (`()` or no written return), or `!`.
///
/// A Result is classified by its success type, so `Result<(), E>` counts as unit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReturnDocKind {
    Value,
    Unit,
    Never,
}

/// Classify the written return in `signature` for `block`, using a Result's success type in place of the Result.
///
/// `block` says whether the fn returns a Result, and `signature` is its parsed signature, if any.
/// `every_callable` carries the rule's `everyCallable` switch; with it off, only value returns other than a Result are checked.
/// Returns the contract kind or None for an unparsed signature, an unknown Result success type, or a return outside the selected scope.
fn return_doc_kind(
    block: &FunctionBlock,
    signature: Option<&syn::Signature>,
    every_callable: bool,
) -> Option<ReturnDocKind> {
    let returned = match &signature?.output {
        syn::ReturnType::Type(_, returned) => Some(returned.as_ref()),
        syn::ReturnType::Default => None,
    };
    let output = if block.returns_result {
        if !every_callable {
            return None;
        }
        Some(result_success_type(returned?)?)
    } else {
        returned
    };
    let kind = match output {
        Some(syn::Type::Never(_)) if block.returns_result => return None,
        Some(syn::Type::Never(_)) => ReturnDocKind::Never,
        None => ReturnDocKind::Unit,
        Some(output) if is_empty_type(output) => ReturnDocKind::Unit,
        Some(_) => ReturnDocKind::Value,
    };
    (every_callable || kind == ReturnDocKind::Value).then_some(kind)
}

/// Recognize explicit no-value prose in rustdoc `text` for the given return `kind`, such as "returns unit" or "never returns".
///
/// `returns_result` marks a unit success value, which prose naming the `Ok` value, such as "Returns `Ok(())` once saved", also documents.
/// Returns true when the prose explains that the function returns unit, returns `Ok` or never returns, as applicable.
fn describes_no_return(text: &str, kind: ReturnDocKind, returns_result: bool) -> bool {
    // Preserve the unit literal before prose normalization drops punctuation.
    let normalized = normalized_contract_text(&text.replace("()", " unit "));
    let phrases: &[&str] = match kind {
        ReturnDocKind::Never => &["never returns", "does not return"],
        ReturnDocKind::Unit | ReturnDocKind::Value => &[
            "returns unit",
            "returns no value",
            "returns nothing",
            "return no value",
            "does not return a value",
            "no return value",
        ],
    };
    contains_any_phrase(&normalized, phrases)
        || (returns_result
            && kind == ReturnDocKind::Unit
            && contains_any_phrase(&normalized, &["returns ok"]))
}

/// The written success type of a `Result<T, ...>` return, such as `String` in `io::Result<String>`.
///
/// `returned` is a declared return type; only a path whose last segment is `Result` is read.
/// Returns the first generic argument when it is a type, or `None` for another type, a bare `Result` or a non-type first argument.
fn result_success_type(returned: &syn::Type) -> Option<&syn::Type> {
    let syn::Type::Path(path) = returned else {
        return None;
    };
    let segment = path
        .path
        .segments
        .last()
        .filter(|segment| segment.ident == "Result")?;
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return None;
    };
    match arguments.args.first()? {
        syn::GenericArgument::Type(success) => Some(success),
        _ => None,
    }
}

/// Report whether a type gives the caller nothing: unit `()` or never `!`.
///
/// `returned` is a declared return type or a `Result` success type.
/// Returns true only for `()` and `!`, false for every other type.
fn is_empty_type(returned: &syn::Type) -> bool {
    match returned {
        syn::Type::Never(_) => true,
        syn::Type::Tuple(tuple) => tuple.elems.is_empty(),
        _ => false,
    }
}

/// Report whether a signature returns exactly the named type, such as `Self`; `&Self` is another type.
///
/// `signature` is the parsed signature and `name` a single-identifier type name such as `Self` or `bool`.
/// Returns true only when the declared return type is that bare one-segment path, false otherwise, including when none is declared.
fn is_returned_type(signature: &syn::Signature, name: &str) -> bool {
    let syn::ReturnType::Type(_, returned) = &signature.output else {
        return false;
    };
    matches!(returned.as_ref(), syn::Type::Path(path) if path.qself.is_none() && path.path.is_ident(name))
}

/// Report whether a fn is a constructor or a builder step: it returns exactly `Self` and takes no receiver,
/// `self` by value or `&self`. A `&mut self` (or `self: &mut Self`) method returning `Self` (`split_off`,
/// `take`) hands back a part,
/// which its summary still has to name.
///
/// `signature` is the parsed signature whose return type and receiver are checked.
/// Returns true for a constructor or builder step, false otherwise.
fn is_constructor_or_builder(signature: &syn::Signature) -> bool {
    is_returned_type(signature, "Self")
        && signature
            .receiver()
            .is_none_or(|receiver| receiver_borrow_mutability(receiver) != Some(true))
}

/// Read whether a method receiver borrows `self`, covering the shorthand and the explicit `self: &Self` form.
///
/// `receiver` is the parsed `self` parameter.
/// Returns `Some(true)` for `&mut self` or `self: &mut Self`, `Some(false)` for `&self` or `self: &Self`,
/// and `None` for `self` by value or any other explicit receiver type such as `self: Box<Self>`.
fn receiver_borrow_mutability(receiver: &syn::Receiver) -> Option<bool> {
    match &receiver.kind {
        syn::ReceiverKind::Reference(_, _, mutability) => Some(mutability.is_some()),
        syn::ReceiverKind::Typed(_, receiver_type) => match receiver_type.as_ref() {
            syn::Type::Reference(reference) => Some(reference.mutability.is_some()),
            _ => None,
        },
        _ => None,
    }
}

/// Report whether a signature returns `bool` or `Option<bool>`, whose meaning a summary has to state.
fn has_bool_result(signature: &syn::Signature) -> bool {
    if is_returned_type(signature, "bool") {
        return true;
    }
    let syn::ReturnType::Type(_, returned) = &signature.output else {
        return false;
    };
    let syn::Type::Path(path) = returned.as_ref() else {
        return false;
    };
    path.path.segments.last().is_some_and(|last| {
        last.ident == "Option"
            && matches!(&last.arguments, syn::PathArguments::AngleBracketed(arguments)
                if matches!(arguments.args.first(), Some(syn::GenericArgument::Type(syn::Type::Path(inner))) if inner.path.is_ident("bool")))
    })
}

/// Report whether the summary opens with an imperative stem naming what comes back, as in
/// `/// Return the FIPS status.` or `/// Get the parsed overrides.`. The word after the stem must name a
/// value, so `Return early` and `Get ready` do not count. `Create` counts only when the fn does not return
/// `bool` or `Option<bool>`, whose meaning a creation summary leaves unsaid, and neither does `Return` on
/// such a fn when the summary gives something back (`to the pool`, `into`, `back`). With no parsed
/// signature nothing counts.
///
/// `summary` is the rustdoc summary sentence and `signature` the parsed signature, if any.
/// Returns true when a `Get`, `Return` or `Create` stem meets those limits, false otherwise.
fn summary_has_return_stem(summary: &str, signature: Option<&syn::Signature>) -> bool {
    const VALUE_OPENERS: &str =
        "the a an this its their whether true false all every each one some none new";
    let words = lowercase_words(summary);
    let [stem, object, ..] = words.as_slice() else {
        return false;
    };
    let Some(signature) = signature.filter(|_| is_listed(VALUE_OPENERS, object)) else {
        return false;
    };
    let is_bool_result = has_bool_result(signature);
    let gives_back = words.iter().any(|word| is_listed("into back", word))
        || words
            .windows(2)
            .any(|pair| pair[0] == "to" && is_listed("the its their a an", &pair[1]));
    match stem.as_str() {
        "get" => true,
        "return" => !(is_bool_result && gives_back),
        "create" => !is_bool_result,
        _ => false,
    }
}

/// Report whether a signature takes `&self` and nothing else.
///
/// `signature` supplies the input list, which must hold exactly one shared-reference receiver.
/// Returns true for a single input that is a shared-reference receiver, false for `&mut self`, `self` by value or any extra parameter.
fn has_only_shared_self_input(signature: &syn::Signature) -> bool {
    signature.inputs.len() == 1
        && matches!(
            signature.inputs.first(),
            Some(syn::FnArg::Receiver(receiver)) if receiver_borrow_mutability(receiver) == Some(false)
        )
}

/// Verbs that read a value rather than change state, in imperative and third-person form.
const QUERY_VERBS: &str = "get gets retrieve retrieves return returns report reports check checks does indicates tells determines exposes provides access accesses yields obtain obtains iterate iterates convert converts compute computes calculate calculates find finds look looks peek peeks borrow borrows view derive derives generate generates resolve resolves build builds make makes treat treats accessor is has";

/// Report whether a summary's first word makes it an action rather than a description of a value: a
/// `Panics`, `Errors` or `Safety` heading, an imperative mutator such as `Remove` or `Clear`, or a
/// third-person verb such as `Removes` or `Resets` that is not a query verb (`Gets`, `Reports`, `Checks`);
/// `Status` and `Previous` end in `-us` and are not verbs.
///
/// `first` is the summary's first word, already lowercased, since every list is matched exactly.
/// Returns true for an action opener, false for a query verb or any other word.
fn is_action_opener(first: &str) -> bool {
    const HEADINGS: &str = "panics errors safety";
    const MUTATORS: &str = "remove reset clear set pop push insert add delete update write flush close open start stop attempt try acquire release take drain append apply supply register send increment decrement lock unlock spawn run consume mark enable disable toggle swap replace cancel purge evict commit refresh reload save store emit notify wake truncate execute kill advance handle";
    if is_listed(HEADINGS, first) || is_listed(MUTATORS, first) {
        return true;
    }
    let is_third_person_verb =
        first.len() > 3 && first.ends_with('s') && !first.ends_with("ss") && !first.ends_with("us");
    is_third_person_verb && !is_listed(QUERY_VERBS, first)
}

/// Report whether a word is one of a space-separated word list.
///
/// `list` holds whitespace-separated words and `word` must equal one of them exactly, case included.
/// Returns true on an exact match, false otherwise.
fn is_listed(list: &str, word: &str) -> bool {
    list.split_whitespace().any(|listed| listed == word)
}

/// Split prose into lowercase ASCII words, dropping punctuation and Markdown ticks.
///
/// `text` is the prose to split; every character that is not an ASCII letter or digit, `_` and non-ASCII letters included, separates words.
/// Returns the words in order, empty when `text` has no ASCII letter or digit.
fn lowercase_words(text: &str) -> Vec<String> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// A getter documented by a description names what it returns, as `/// Logging filter level.` does on
/// `fn log_level(&self) -> LevelFilter`. It counts only when the fn takes `&self` and nothing else and the
/// summary names the value word ([`getter_value_word`]) or its plural. A noun opening such as
/// `Direction of the search` also counts; an action such as `Lock the mutex` still needs return prose.
///
/// `block` supplies the fn name the value word comes from, `signature` is the parsed signature, if any, and `summary` the summary sentence.
/// Returns true when the summary names the getter's value as described, false otherwise or when `signature` is `None`.
fn is_getter_summary_naming_value(
    block: &FunctionBlock,
    signature: Option<&syn::Signature>,
    summary: &str,
) -> bool {
    let Some(signature) = signature.filter(|signature| has_only_shared_self_input(signature))
    else {
        return false;
    };
    let Some(value_word) = getter_value_word(block) else {
        return false;
    };
    let names_value = |word: &str| {
        word == value_word
            || word.strip_suffix('s') == Some(value_word.as_str())
            || value_word.strip_suffix('s') == Some(word)
    };
    let words = lowercase_words(described_clause(summary));
    // A getter's value noun can open a description of what the caller receives, as in `Direction of the search`.
    if words.first() == Some(&value_word) {
        return !has_bool_result(signature)
            && words.get(1).is_some_and(|word| word == "of")
            && words.len() >= 3;
    }
    let named_at = words
        .iter()
        .skip(1)
        .position(|word| names_value(word))
        .map(|index| index + 1);
    named_at.is_some_and(|named_at| {
        !names_value(&words[0])
            && words[named_at - 1] != "to"
            && is_descriptive_summary(&words, named_at, has_bool_result(signature))
    })
}

/// Accept `Converts an i128 to a Number` only when `Number` is the parsed direct or optional return value.
/// A different destination or an unknown return shape still asks the caller for return documentation.
///
/// `summary` is the rustdoc summary sentence and `signature` the parsed signature, if any.
/// Returns true only when `summary` is `Convert` or `Converts`, an article, one or more words, then `to`, an article and the return type's name.
/// It is false for a `bool` or `Option<bool>` result and for an unparsed signature.
fn is_conversion_summary_naming_return_value(
    summary: &str,
    signature: Option<&syn::Signature>,
) -> bool {
    // Without a parsed non-boolean return type, prose alone cannot establish the conversion's result.
    let Some(signature) = signature.filter(|signature| !has_bool_result(signature)) else {
        return false;
    };
    // An unknown or complex return shape needs a fuller description for API readers.
    let Some(returned_name) = returned_value_type_name(signature) else {
        return false;
    };
    let words = lowercase_words(summary);
    // A summary with no input words cannot tell callers what is converted.
    let [verb, source, ..] = words.as_slice() else {
        return false;
    };
    // A summary must name the input before it can describe a conversion into the return value.
    if !is_listed("convert converts", verb) || !is_listed("a an the", source) {
        return false;
    }
    // Missing destination words leave callers unsure what the conversion produces.
    let Some(destination_start) = words.len().checked_sub(3) else {
        return false;
    };
    destination_start >= 3
        && words[destination_start] == "to"
        && is_listed("a an the", &words[destination_start + 1])
        && words[destination_start + 2] == returned_name.to_ascii_lowercase()
}

/// Read a simple `T` or `Option<T>` result so conversion prose can name exactly what callers receive.
/// Complex or qualified types stay outside this wording exception.
///
/// `signature` is the parsed signature whose declared return type is read.
/// Returns the bare type name, or the inner name for `Option<T>` when that is a bare name.
/// It is `None` for no return type, a non-path type, a qualified or multi-segment path, or other generic arguments.
fn returned_value_type_name(signature: &syn::Signature) -> Option<String> {
    // A function without an explicit return type has no destination to compare with its docs.
    let syn::ReturnType::Type(_, returned) = &signature.output else {
        return None;
    };
    // Non-path types cannot be named by this narrow summary form.
    let syn::Type::Path(path) = returned.as_ref() else {
        return None;
    };
    // A qualified or multi-segment type leaves the short destination name ambiguous.
    if path.qself.is_some() || path.path.segments.len() != 1 {
        return None;
    }
    let segment = &path.path.segments[0];
    // A direct return type may be named as written when it has no generic arguments.
    if segment.ident != "Option" {
        return matches!(segment.arguments, syn::PathArguments::None)
            .then(|| segment.ident.to_string());
    }
    // Only a single optional value is simple enough for this wording exception.
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return None;
    };
    // Multiple generic arguments do not identify one value for the caller.
    if arguments.args.len() != 1 {
        return None;
    }
    // The optional inner type must itself be a plain named value.
    let syn::GenericArgument::Type(syn::Type::Path(inner)) = &arguments.args[0] else {
        return None;
    };
    inner
        .qself
        .is_none()
        .then(|| inner.path.get_ident().map(ToString::to_string))
        .flatten()
}

/// Report whether a `bool` summary says what `true` means: `whether`, `true` or `false`, a `Does`, `Is`, `Has` or
/// `Can` question, or `if` after a query verb (`Checks if`). An `if` after an action states a precondition, as in
/// `Signal parked waiters if any are sleeping.`
///
/// `words` is the lowercased summary and `opener` its first word after any leading adverb.
/// Returns true when the summary states what `true` means in one of those ways, false otherwise.
fn has_bool_meaning(words: &[String], opener: &str) -> bool {
    words
        .iter()
        .any(|word| is_listed("whether true false", word))
        || is_listed("does is has can", opener)
        || (is_listed(QUERY_VERBS, opener) && words.iter().any(|word| word == "if"))
}

/// The clause of a summary that describes the value: after a conditional lead-in such as `If this error is with
/// a table,` it is the rest (`the name of the table.`), which says what comes back when the condition holds.
///
/// `summary` is the rustdoc summary sentence; only its first comma can end a lead-in, which must open with `if` or `when`.
/// Returns the text after that comma, or the whole `summary` when there is no such lead-in.
fn described_clause(summary: &str) -> &str {
    match summary.split_once(',') {
        Some((condition, rest))
            if lowercase_words(condition)
                .first()
                .is_some_and(|word| is_listed("if when", word)) =>
        {
            rest
        }
        _ => summary,
    }
}

/// The value a getter's name promises: its final `_` segment, unless that is a quantifier such as `all` or
/// `once`, which names no value (`notify_all`, `poll_once`).
///
/// `block` supplies the fn name, read after its last `::`.
/// Returns the lowercased segment, or `None` when it is under two characters or a skipped word such as `now`, `mut` or `async`.
fn getter_value_word(block: &FunctionBlock) -> Option<String> {
    let fn_name = block.name.rsplit("::").next().unwrap_or(&block.name);
    fn_name
        .rsplit('_')
        .next()
        .map(str::to_ascii_lowercase)
        .filter(|word| {
            word.len() >= 2 && !is_listed("all once now mut ref async blocking unchecked", word)
        })
}

/// Report whether a summary whose word at `named_at` names the value reads as a description of it. An action
/// opener ([`is_action_opener`]) or `Create` never counts, read past a leading adverb (`Cheaply convert`), unless
/// an article opens the summary (`This socket's local port.`). A `bool` result counts once the summary says what
/// `true` means (`whether`, `true`, `false`, `if` after a query verb as in `Checks if`, or a `Does` or `Is`
/// question). Any other result counts when
/// the summary opens with an article or a query verb (`Gets`, `Iterate`, `Convert`), or has no article before
/// the named word, as a bare noun phrase does, so `Truncate the log.` on `fn log` is an action.
///
/// `words` is the lowercased summary and `named_at` the index of the word that names the value.
/// `is_bool_result` says whether the fn returns `bool` or `Option<bool>`.
///
/// Returns true when the summary reads as a description of the value, false otherwise.
/// Panics if `words` is empty; a `named_at` past its end can also panic in the final article check.
fn is_descriptive_summary(words: &[String], named_at: usize, is_bool_result: bool) -> bool {
    const ARTICLES: &str = "the a an this that its their";
    let opener = words
        .iter()
        .take(named_at)
        .find(|word| !(word.len() > 5 && word.ends_with("ly") && !is_action_opener(word)))
        .map_or(words[0].as_str(), String::as_str);
    let opens_with_article = is_listed(ARTICLES, opener);
    if !opens_with_article && (is_action_opener(opener) || opener == "create") {
        return false;
    }
    if is_bool_result {
        return has_bool_meaning(words, opener);
    }
    opens_with_article
        || is_listed(QUERY_VERBS, opener)
        || !words[..named_at]
            .iter()
            .any(|word| is_listed(ARTICLES, word))
}

/// Build the `docs.missing-return-doc` advisory for a function whose rustdoc leaves its return undescribed.
///
/// `file` and `block` locate the finding, and `kind` identifies a value return, unit return, or diverging function.
/// Returns the finding with medium confidence and a remediation asking for return prose or a `# Returns` section.
fn missing_return_doc_finding(
    file: &SourceFile,
    block: &FunctionBlock,
    kind: ReturnDocKind,
) -> Finding {
    // A Result reaches this rule only for its success value; the `# Errors` rule asks about its failures.
    let described = if block.returns_result {
        "the success value"
    } else {
        "the return value"
    };
    let (problem, remediation) = match kind {
        ReturnDocKind::Value => (
            format!("returns a value; its rustdoc does not describe what {described} represents."),
            "Describe the return value in prose or in a `# Returns` section. Include meaningful empty or boundary cases.",
        ),
        ReturnDocKind::Unit if block.returns_result => (
            "returns no value on success; its rustdoc does not describe the return.".to_string(),
            "Describe what a successful unit return means in prose or in a `# Returns` section.",
        ),
        ReturnDocKind::Unit => (
            "returns no value; its rustdoc does not describe the return.".to_string(),
            "State that the function returns no value in prose or in a `# Returns` section.",
        ),
        ReturnDocKind::Never => (
            "never returns; its rustdoc does not say so.".to_string(),
            "Say that the function never returns and describe how it transfers or ends control.",
        ),
    };
    block_finding_with_extras(
        BlockFindingDescriptor {
            rule_id: "docs.missing-return-doc",
            message: format!("{} `{}` {}", callable_label(block), block.name, problem),
            file,
            block,
            severity: Severity::Advisory,
            pillar: Pillar::Documentation,
        },
        BlockFindingExtras {
            confidence: Confidence::Medium,
            remediation: Some(remediation.to_string()),
            metadata: json!({}),
        },
    )
}

/// Check closures assigned to `const` and `static` items as callables, for each documentation rule whose `everyCallable` switch is on.
/// With every switch off, no closure is checked.
///
/// Each of `blocks` from `file` goes through the public-doc, parameter and return rules whose switch `config` turns on, adding to `findings`.
/// Returns unit.
pub(crate) fn analyse_closure_item_docs(
    file: &SourceFile,
    blocks: &[FunctionBlock],
    config: &Config,
    findings: &mut Vec<Finding>,
) {
    for block in blocks {
        if is_every_callable(config, "docs.missing-public-doc") {
            analyse_public_function_doc(file, block, config, findings);
        }
        if is_every_callable(config, "docs.missing-param-doc") {
            analyse_missing_param_doc(file, block, config, findings);
        }
        if is_every_callable(config, "docs.missing-return-doc") {
            analyse_missing_return_doc(file, block, config, findings);
        }
    }
}

/// Read `rules.<rule_id>.options.everyCallable`, the switch that widens a documentation rule past
/// public functions; an unset switch reads as true, so only an explicit false keeps the rule public-only.
///
/// `config` is the loaded configuration and `rule_id` a documentation rule id such as `docs.missing-param-doc`.
/// Returns false when config sets the option to false for the rule, true otherwise.
fn is_every_callable(config: &Config, rule_id: &str) -> bool {
    config.is_rule_option_enabled(rule_id, "everyCallable")
}

/// Report whether a documentation rule checks this function: a public function outside test code, or any
/// function outside test code when `every_callable` carries the rule's `everyCallable` switch.
///
/// `block` is the parsed function; a test function or one in a test context is never checked.
/// Returns true when the function is in scope, false otherwise.
fn is_documentable_block(block: &FunctionBlock, every_callable: bool) -> bool {
    (block.is_externally_public || every_callable) && !block.is_test && !block.test_context
}

/// Report whether the parameter and return rules skip this function as a frontend bridge
/// (`#[tauri::command]`, `#[wasm_bindgen]` and the others [`has_frontend_bridge_attr`] matches). A bridge is
/// skipped only while the rule's `everyCallable` switch, carried by `every_callable`, is off.
///
/// `block` is the parsed function whose source is searched for a bridge attribute.
/// Returns true for a bridge while the switch is off, false otherwise.
fn is_skipped_bridge(block: &FunctionBlock, every_callable: bool) -> bool {
    !every_callable && has_frontend_bridge_attr(&block.body)
}

/// Name a function in a documentation message. Only an externally public function is called public, so a
/// private or crate-visible function that `everyCallable` brings into scope reads as a plain function.
///
/// `block` is the function being reported.
/// Returns `Public function` for an externally public `block` and `Function` for any other.
fn callable_label(block: &FunctionBlock) -> &'static str {
    if block.is_externally_public {
        "Public function"
    } else {
        "Function"
    }
}

/// Return the parser-attached function rustdoc used by every documentation rule.
///
/// `block` is the parsed function whose attached rustdoc, if any, is read.
/// Returns the rustdoc text with its start line, or empty text with no source line when the function has no supported outer comment.
pub(crate) fn function_doc_text(block: &FunctionBlock) -> DocCommentText {
    // Absence means the user supplied no supported outer comment for this function.
    match &block.rustdoc {
        // Attached rustdoc gives every function-doc rule the same normalized source text.
        Some(rustdoc) => DocCommentText {
            text: rustdoc.text.clone(),
            source_line: Some(rustdoc.start_line),
        },
        // No supported comment keeps absence distinct from an intentionally empty doc comment.
        None => DocCommentText {
            text: String::new(),
            source_line: None,
        },
    }
}

/// Normalized function rustdoc plus the source-presence fact used by rule consumers.
/// Empty text means the user attached an empty doc comment; no source line means
/// there was no supported outer comment and the missing-public-doc rule may fire.
pub(crate) struct DocCommentText {
    text: String,
    source_line: Option<usize>,
}

impl DocCommentText {
    /// Report whether the user attached a supported outer comment to the function.
    ///
    /// Returns true when a source line was recorded, even for an empty comment, and false when no comment was attached.
    pub(crate) fn is_present(&self) -> bool {
        self.source_line.is_some()
    }

    /// Find a Markdown rustdoc heading required by an API-contract rule.
    ///
    /// `heading` is the section name, such as `Panics`; a trimmed line that starts with one to three `#` marks, a space and the name matches.
    /// Returns true when any line matches, so `# Errors and panics` also counts for `Errors`.
    pub(crate) fn contains_section(&self, heading: &str) -> bool {
        self.text.lines().any(|line| {
            let trimmed = line.trim();
            let with_one = format!("# {heading}");
            let with_two = format!("## {heading}");
            let with_three = format!("### {heading}");
            trimmed.starts_with(&with_one)
                || trimmed.starts_with(&with_two)
                || trimmed.starts_with(&with_three)
        })
    }

    /// Return the first sentence of the first paragraph, joined into one line, where a rustdoc summary names
    /// what the item is or does; a summary sentence may wrap onto the next line.
    pub(crate) fn summary(&self) -> String {
        let paragraph: Vec<&str> = self
            .text
            .lines()
            .map(str::trim)
            .skip_while(|line| line.is_empty())
            .take_while(|line| !line.is_empty())
            .collect();
        let paragraph = paragraph.join(" ");
        paragraph.split(". ").next().unwrap_or_default().to_string()
    }

    /// Report whether attached rustdoc contains no usable prose.
    ///
    /// Returns true when the text is empty or only whitespace, which includes a function with no attached comment.
    pub(crate) fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
    }

    /// Find a parameter name as a complete rustdoc word rather than a substring.
    ///
    /// `name` is the identifier to look for; matching ignores ASCII case and treats ASCII letters, digits and `_` as word characters.
    /// Returns true at the first occurrence with no word character on either side, and false otherwise.
    pub(crate) fn has_identifier_mention(&self, name: &str) -> bool {
        let lower = self.text.to_ascii_lowercase();
        let needle = name.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let pattern_len = needle.len();
        let mut index = 0usize;
        // Each matching word is checked until the user's prose contains the full identifier.
        while let Some(found) = lower[index..].find(needle.as_str()) {
            let absolute = index + found;

            // A complete identifier mention satisfies the parameter contract for the user.
            if is_word_boundary_match(bytes, absolute, pattern_len) {
                return true;
            }
            index = absolute + pattern_len;
        }
        false
    }

    /// Accept an explicit Returns heading or concise equivalent contract prose.
    pub(crate) fn has_returns_section(&self) -> bool {
        // An explicit heading is the clearest return-value contract for the user.
        if self.contains_section("Returns") {
            return true;
        }
        let lower = self.text.to_ascii_lowercase();
        lower.contains("returns ")
            || lower.contains("returning ")
            || lower.contains("yields ")
            || lower.contains("produces ")
            || lower.contains("provides ")
    }

    /// Accept concise prose that explains when a Result-returning function fails.
    fn has_error_contract_prose(&self) -> bool {
        let normalized = normalized_contract_text(&self.text);
        contains_any_phrase(
            &normalized,
            &[
                "returns err",
                "returns an error",
                "return error",
                "fails when",
                "fails if",
                "fail when",
                "fail if",
                "errors when",
                "errors if",
                "error when",
                "error if",
            ],
        )
    }

    /// Accept concise prose that identifies a panic trigger and reject denial-only text.
    ///
    /// Returns false when the text contains a denial such as `never panics` or `does not panic`, even beside a trigger phrase.
    /// Otherwise it returns true when a trigger phrase such as `panics if` or `panic when` appears, and false when none does.
    fn has_panic_contract_prose(&self) -> bool {
        let normalized = normalized_contract_text(&self.text);

        // A no-panic statement does not document the real panic path found in the function.
        if contains_any_phrase(
            &normalized,
            &[
                "never panic",
                "never panics",
                "does not panic",
                "doesnt panic",
            ],
        ) {
            return false;
        }
        contains_any_phrase(
            &normalized,
            &[
                "panics when",
                "panics if",
                "panic when",
                "panic if",
                "will panic when",
                "will panic if",
            ],
        )
    }

    /// Accept concise single-parameter prose that still explains the caller's input contract. The parameter
    /// rule consults this only while its `everyCallable` switch is off.
    ///
    /// Returns true when the normalized text contains a keyword such as `input`, `path`, `name` or `bytes` as a whole word, false otherwise.
    fn has_single_parameter_contract_prose(&self) -> bool {
        let normalized = normalized_contract_text(&self.text);
        contains_any_phrase(
            &normalized,
            &[
                "input",
                "argument",
                "parameter",
                "payload",
                "request",
                "source",
                "target",
                "path",
                "name",
                "identifier",
                "buffer",
                "bytes",
                "text",
                "slice",
            ],
        )
    }
}

/// Reduce rustdoc text to lowercase ASCII words separated by single spaces, so contract phrases match regardless of punctuation.
///
/// `input` is the raw rustdoc text; every character that is not an ASCII letter or digit becomes a word break.
/// Returns the words joined by single spaces, empty when `input` has no ASCII letter or digit.
fn normalized_contract_text(input: &str) -> String {
    let raw: String = input
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Check normalized text for any of several phrases, matching whole words only.
///
/// `haystack` is text from `normalized_contract_text` and `phrases` are lowercase phrases of words separated by single spaces.
/// Returns true when some phrase appears with a space or the text edge on each side, false otherwise.
fn contains_any_phrase(haystack: &str, phrases: &[&str]) -> bool {
    let padded = format!(" {haystack} ");
    phrases
        .iter()
        .any(|phrase| padded.contains(&format!(" {phrase} ")))
}

/// Check that a match found in a byte string is a whole word rather than part of a longer identifier.
///
/// `bytes` is the searched text, `absolute` the match's start offset and `pattern_len` its length in bytes.
/// Returns true when neither the byte before nor the byte after the match is a word character, the text edges counting as boundaries.
/// Panics if `absolute` is greater than the length of `bytes`.
fn is_word_boundary_match(bytes: &[u8], absolute: usize, pattern_len: usize) -> bool {
    let before_ok = absolute == 0 || !is_word_char(bytes[absolute - 1]);
    let after_pos = absolute + pattern_len;
    let after_ok = match bytes.get(after_pos) {
        None => true,
        Some(byte) => !is_word_char(*byte),
    };
    before_ok && after_ok
}

/// Classify a byte as part of an identifier word for whole-word matching.
///
/// `byte` is one byte of the searched text.
/// Returns true for an ASCII letter, digit or `_`, false for anything else.
fn is_word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
