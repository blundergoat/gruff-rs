//! Comment and item parsing supplies source facts to Rust's documentation and function rules.
//! A user reaches this layer when a scan reads repair comments or parsed functions in a source file.
//! It keeps the original report locations while carrying private context needed for precise checks.

use super::*;

/// Run the commented-out-code check on one Rust source file, skipping a clippy or rustc UI test file.
///
/// `source` is the file's text; string literals are masked before comments are extracted from it.
/// `file` supplies the report path, and each finding is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_comment_rules(file: &SourceFile, source: &str, findings: &mut Vec<Finding>) {
    let masked = strip_rust_string_literals(source);
    let comments = extract_rust_comments(&masked);
    if !is_ui_test_source(&masked) {
        analyse_commented_out_code(file, &comments, findings);
    }
}

/// Report non-doc comments holding disabled Rust code, one finding per unbroken snippet; the caller skips a clippy UI test file.
///
/// A line counts when [`is_disabled_rust_code`] accepts it and a snippet holding it parses, ignoring any trailing `//` comment in that code.
/// A Markdown-fenced example is documentation and placeholder pseudocode such as `if .. { insert }` is prose, so neither is reported.
/// Nor is a comment run that `is_illustration` recognises as explaining the code beside it.
///
/// `comments` holds every comment extracted from the file, doc comments included; only non-doc comments are judged.
/// `file` supplies the report path, and each finding is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_commented_out_code(
    file: &SourceFile,
    comments: &[RustComment],
    findings: &mut Vec<Finding>,
) {
    for block in contiguous_comment_blocks(comments) {
        let code: Vec<&str> = block
            .iter()
            .map(|comment| without_trailing_comment(&comment.text))
            .collect();
        let Some(first_code) = code.iter().position(|line| is_disabled_rust_code(line)) else {
            continue;
        };
        // A line with a keyword shows best where the code starts, because a call can also belong to the prose.
        let first_keyword = code
            .iter()
            .position(|line| opens_with_rust_keyword(line) && is_disabled_rust_code(line));
        if is_illustration(&block, first_keyword.unwrap_or(first_code)) {
            continue;
        }
        for index in snippet_starts(&code, first_code) {
            analyse_commented_out_code_comment(file, block[index], findings);
        }
    }
}

/// Find where each unbroken snippet of a comment run starts. Neighbouring statements were disabled together, so the reader decides about them once.
///
/// `code` holds the run's lines with trailing comments removed, and `first_code` is the index of its first code-looking line.
/// A snippet is the run minus prose before that line and after the last code-ending line, or a window from a code-looking line.
/// Returns the index of the first line of each snippet, in reading order.
fn snippet_starts(code: &[&str], first_code: usize) -> Vec<usize> {
    let last_code = code
        .iter()
        .rposition(|line| line.ends_with([';', '{', '}', ',', ')', ']']))
        .map_or(code.len(), |index| index + 1)
        .max(first_code + 1);
    let is_whole_snippet = is_snippet(&code[first_code..last_code]);
    let mut starts = Vec::new();
    let mut index = first_code;
    let mut follows_code = false;
    while index < code.len() {
        let end = if !is_disabled_rust_code(code[index]) {
            None
        } else if is_whole_snippet && index < last_code {
            Some(last_code)
        } else {
            snippet_end(code, index)
        };
        if end.is_some() && !follows_code {
            starts.push(index);
        }
        // A line that only looks like code, such as `total += $value;`, does not end the block.
        follows_code = end.is_some() || (follows_code && code[index].ends_with([';', '{', '}']));
        index = end.unwrap_or(index + 1);
    }
    starts
}

/// Report whether a comment run shows code to explain something rather than to keep it for later.
///
/// Either the prose above the first code line introduces it, as in `// This expands to:`, or a caret line points into it.
/// A lead-in that says the code was switched off or replaced keeps the finding.
///
/// `block` holds the run's comments and `first_code` is the index of its first code line.
/// The full comment text decides, because the `//` of a link would otherwise end the line in a colon.
/// Returns true for an illustration, and false when nothing in the run marks it as one.
fn is_illustration(block: &[&RustComment], first_code: usize) -> bool {
    static DISABLED_REGEX: OnceLock<Regex> = OnceLock::new();
    static INTRODUCES_REGEX: OnceLock<Regex> = OnceLock::new();
    let points_into_code = |comment: &&RustComment| {
        let mark = comment.text.trim_start_matches([' ', '|']);
        mark.starts_with("^^") || mark.starts_with("^-")
    };
    if block.iter().any(points_into_code) {
        return true;
    }
    let mut lead = block[..first_code]
        .iter()
        .map(|comment| comment.text.trim_end());
    // A line such as `counter += 1;` is part of the code below the prose.
    let is_prose = |line: &&str| !line.is_empty() && !line.ends_with([';', '{', '}']);
    lead.rfind(is_prose).is_some_and(|lead| {
        static_regex(
            &INTRODUCES_REGEX,
            r"(?i)(?::|\be\.g\.|\bi\.e\.|\bfor example|\bsuch as|\blike|\bequivalent to|\bexamples?)$",
        )
        .is_match(lead)
            && !static_regex(
                &DISABLED_REGEX,
                r"(?i)\b(?:todo|fixme|old|original(?:ly)?|previous(?:ly)?|before|was|used\s+to|disabled?|removed?|temporar(?:y|ily)|restore|re-?enable|uncomment|comment(?:ed|ing)?[ -]out|hack|debug)\b",
            )
            .is_match(lead)
    })
}

/// Report whether lines form disabled code: they parse as Rust and hold no pseudocode placeholder.
///
/// Comment text is untrusted, so text the parser could recurse through too deeply counts as prose and is never parsed:
/// - a snippet longer than 16 KiB;
/// - a snippet with more than 256 tokens that can open a nested expression: a bracket, an assignment or prefix operator,
///   a closure bar, or `return`, `break`, `yield`, `move`, `box`, `let` or `become`.
///
/// A comment such as `// let x = ((((…1))));` or `// a=a=a=…1;` nested thousands deep would otherwise overflow the stack and abort the run.
///
/// Returns true when `lines`, joined with newlines, stay within both limits, hold no placeholder and parse as Rust items or statements.
fn is_snippet(lines: &[&str]) -> bool {
    const MAX_SNIPPET_BYTES: usize = 16 * 1024;
    const MAX_NESTING_TOKENS: usize = 256;
    let text = lines.join("\n");
    if text.len() > MAX_SNIPPET_BYTES {
        return false;
    }
    let nesting_marks = text
        .chars()
        .filter(|character| {
            matches!(
                character,
                '(' | '[' | '{' | '<' | '|' | '-' | '!' | '*' | '&' | '='
            )
        })
        .count();
    let nesting_words = text
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .filter(|word| {
            matches!(
                *word,
                "return" | "break" | "yield" | "move" | "box" | "let" | "become"
            )
        })
        .count();
    nesting_marks + nesting_words <= MAX_NESTING_TOKENS
        && !has_code_placeholder(&text)
        && is_parseable_rust(&text)
}

/// Find where the snippet that starts at `start` ends, trying the shortest window first, so prose after it
/// in the same comment run does not hide it. A snippet ends where code does, so only a window whose last line
/// ends in `;`, `}`, `)` or `]` is parsed; a run of `{`-ending lines costs no parse at all.
///
/// `code` holds a comment run's lines with trailing comments removed, and each window is at most 24 lines long.
/// A line that is a whole statement gets no larger window, because more lines cannot make it parse.
/// Returns the index after the first window that passes `is_snippet`, or `None` when none does.
fn snippet_end(code: &[&str], start: usize) -> Option<usize> {
    const WINDOW_LINES: usize = 24;
    let window = if is_whole_statement(code[start]) {
        1
    } else {
        WINDOW_LINES
    };
    (start + 1..=code.len().min(start + window))
        .filter(|&end| code[end - 1].ends_with([';', '}', ')', ']']))
        .find(|&end| is_snippet(&code[start..end]))
}

/// Report whether `line` closes every bracket it opens and ends in a semicolon.
///
/// Returns false when a string runs on into the next line, because its text then hides the end of `line`.
fn is_whole_statement(line: &str) -> bool {
    let code = crate::strip_rust_string_literals(line);
    let count = |brackets: [char; 3]| code.matches(brackets).count();
    code.ends_with(';') && count(['(', '[', '{']) == count([')', ']', '}'])
}

/// Report whether a file is a clippy or rustc UI test: some line's own first comment is an annotation such as
/// `//~^ ERROR` or `//~v lint_name`. A `//~` mentioned inside another comment, a doc comment or a block comment,
/// and a `//~~~~` or `//~ Helpers` banner, do not count.
///
/// `masked` is the file's text with its string literals masked, as the caller passes it.
/// Returns true when any line carries such an annotation; the caller then skips the commented-out-code check.
fn is_ui_test_source(masked: &str) -> bool {
    static UI_ANNOTATION_REGEX: OnceLock<Regex> = OnceLock::new();
    let annotation = static_regex(
        &UI_ANNOTATION_REGEX,
        r"^//~(?:\^+|v+|\|)?\s*(?:ERROR|WARN|WARNING|NOTE|HELP|SUGGESTION|[a-z][a-z0-9_:]*)\b",
    );
    masked.lines().any(|line| {
        line.find("//").is_some_and(|position| {
            !line[..position].contains("/*") && annotation.is_match(&line[position..])
        })
    })
}

/// Split non-doc comments into runs on consecutive lines, leaving out Markdown-fenced lines, so each run
/// can be judged as one snippet. A fence never reaches past the end of its run.
///
/// `comments` holds one file's extracted comments, doc comments included; only non-doc comments enter a run.
/// Returns the runs in order, each non-empty; empty when no non-doc comment remains outside a fence.
fn contiguous_comment_blocks(comments: &[RustComment]) -> Vec<Vec<&RustComment>> {
    let mut blocks: Vec<Vec<&RustComment>> = Vec::new();
    let mut in_fence = false;
    let mut previous_line: Option<usize> = None;
    for comment in comments.iter().filter(|comment| !comment.is_doc) {
        if previous_line.is_none_or(|line| comment.line != line + 1) {
            in_fence = false;
            blocks.push(Vec::new());
        }
        previous_line = Some(comment.line);
        if comment.text.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if let Some(block) = blocks.last_mut().filter(|_| !in_fence) {
            block.push(comment);
        }
    }
    // A run made only of a fenced example keeps no line, and an empty run holds nothing to judge.
    blocks.retain(|block| !block.is_empty());
    blocks
}

/// Report whether text parses as Rust items or as statements inside a block.
///
/// Returns true when `text` parses as a whole file of items or, wrapped in braces, as a block; false when both parses fail.
fn is_parseable_rust(text: &str) -> bool {
    syn::parse_str::<syn::File>(text).is_ok()
        || syn::parse_str::<syn::Block>(&format!("{{\n{text}\n}}")).is_ok()
}

/// Report a placeholder that marks pseudocode outside string literals: `...`, `…`, or a bare `..` standing
/// for an elided expression.
///
/// `text` is a candidate snippet; its string literals are masked first, so `...` inside a string is not a placeholder.
/// Returns true when a placeholder is found, which makes the caller treat the snippet as prose.
fn has_code_placeholder(text: &str) -> bool {
    let code = crate::strip_rust_string_literals(text);
    code.contains("...")
        || code.contains('…')
        || code
            .match_indices("..")
            .any(|(index, _)| is_elided_expression(&code, index))
}

/// A spaced `..` stands for an elided expression when a keyword, an operator or the line start precedes it, as in `if .. {` or `x = ..;`.
///
/// A spaced range (`0 .. n`, `start .. end`) and a rest pattern (`Some(..)`, `{ x, .. }`, `(first, ..)`) are code.
/// A slice (`[..]`) and a struct update (`..Default::default()`) are code too.
///
/// `code` is the snippet text with string literals masked, and `index` is the byte offset of the `..` being judged.
/// Returns true for an elided expression, and false for the code forms above or for a `..` that is not spaced.
/// Spaced means whitespace or the snippet start before the `..`, and whitespace, `;` or the snippet end after it.
fn is_elided_expression(code: &str, index: usize) -> bool {
    const KEYWORDS: &[&str] = &[
        "if", "match", "while", "for", "in", "return", "else", "let", "loop",
    ];
    let before = &code[..index];
    let after = &code[index + 2..];
    let is_spaced_before = before.is_empty() || before.ends_with(char::is_whitespace);
    let is_spaced_after =
        after.is_empty() || after.starts_with(char::is_whitespace) || after.starts_with(';');
    if !is_spaced_before || !is_spaced_after {
        return false;
    }
    let previous = before.trim_end();
    // Step back by the separator's own width: a Rust identifier such as `café` may end in a multi-byte letter.
    let word_start = previous
        .char_indices()
        .rev()
        .find(|(_, character)| !character.is_alphanumeric() && *character != '_')
        .map_or(0, |(position, character)| position + character.len_utf8());
    let previous_word = &previous[word_start..];
    if previous_word.is_empty() {
        return !matches!(
            previous.chars().last(),
            Some(',' | '(' | '[' | '{' | ')' | ']')
        );
    }
    KEYWORDS.contains(&previous_word)
}

/// Emit one commented-out-code finding for a comment the caller has judged to be disabled code.
///
/// The finding is advisory with medium confidence, reported at the line of `comment` in `file` and appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_commented_out_code_comment(
    file: &SourceFile,
    comment: &RustComment,
    findings: &mut Vec<Finding>,
) {
    findings.push(Finding::new(FindingDescriptor {
                rule_id: "docs.commented-out-code".to_string(),
                message: "Comment payload looks like disabled Rust code; remove or document intent.".to_string(),
                file_path: file.display_path.clone(),
                line: Some(comment.line),
                severity: Severity::Advisory,
                pillar: Pillar::Documentation,
                confidence: Confidence::Medium,
                symbol: None,
                remediation: Some(
                    "Delete the commented-out code or convert it to a comment explaining why it is intentionally kept."
                        .to_string(),
                ),
                metadata: json!({}),
            }));
}

/// Judge whether one comment line looks like a disabled Rust statement or item rather than prose.
///
/// `text` is one comment line's payload. A line that opens with a keyword must end in `;`, `{` or `}`.
/// Any other line counts only as a whole call or macro, such as `assert_eq!(a, b);`. An assignment does not count, because SQL and
/// pseudocode look the same.
/// Returns true for such a line of at least five bytes; false otherwise.
pub(crate) fn is_disabled_rust_code(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() < 5 {
        return false;
    }
    if !opens_with_rust_keyword(trimmed) {
        return is_whole_call(trimmed);
    }
    let last = trimmed.as_bytes().last().copied().unwrap_or(0);
    matches!(last, b';' | b'}' | b'{')
}

/// Report whether `text` opens like a Rust statement or item, with a keyword such as `let `, `fn ` or `impl `, or with `self.`.
///
/// Returns false for prose, and for a call or an assignment without a keyword.
fn opens_with_rust_keyword(text: &str) -> bool {
    const STARTERS: &[&str] = &[
        "let ",
        "let mut ",
        "fn ",
        "pub fn ",
        "pub(",
        "use ",
        "if ",
        "match ",
        "for ",
        "while ",
        "loop {",
        "return ",
        "return;",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "type ",
        "const ",
        "static ",
        "async fn ",
        "unsafe ",
        "mod ",
        "mut ",
        "self.",
    ];
    let text = text.trim_start();
    STARTERS.iter().any(|prefix| text.starts_with(prefix))
}

/// Report whether `text` is a whole call or macro up to its semicolon, such as `store.save(first)?.log();`.
///
/// Returns false for text that does not parse as Rust, and for any other statement, such as `totals[0] += 1;`.
fn is_whole_call(text: &str) -> bool {
    if !text.ends_with(';') || !is_snippet(&[text]) {
        return false;
    }
    let statements = syn::parse_str::<syn::Block>(&format!("{{{text}}}"));
    match statements.as_ref().map(|block| block.stmts.first()) {
        // `m! {} - 1;` is a macro and then a second statement.
        Ok(Some(syn::Stmt::Macro(call))) => call.semi_token.is_some(),
        Ok(Some(syn::Stmt::Expr(expr, _))) => is_call(expr),
        _ => false,
    }
}

/// Report whether `expr` calls something, looking through a final `?` or `.await`.
///
/// Returns true for a function call, a method call and a macro, and false for every other expression.
/// `TODO(name)` is a note to its author, so a function written in capitals does not count.
fn is_call(expr: &syn::Expr) -> bool {
    let has_lowercase = |name: &syn::Ident| name.to_string().contains(char::is_lowercase);
    match expr {
        syn::Expr::Call(call) => match &*call.func {
            syn::Expr::Path(function) => function.path.get_ident().is_none_or(has_lowercase),
            _ => true,
        },
        syn::Expr::MethodCall(_) | syn::Expr::Macro(_) => true,
        syn::Expr::Try(tried) => is_call(&tried.expr),
        syn::Expr::Await(awaited) => is_call(&awaited.base),
        _ => false,
    }
}

/// Report externally public structs, enums, traits and inline modules without a doc comment, walking every item of a parsed file.
///
/// `ast` is the parsed file, `file` supplies the report path, and each finding is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_item_rules(file: &SourceFile, ast: &syn::File, findings: &mut Vec<Finding>) {
    for item in &ast.items {
        analyse_public_item(file, item, findings);
    }
}

/// Check one item for a missing public doc, recursing into an inline module's items; only structs, enums, traits and modules are checked.
///
/// `item` is the item to check, `file` supplies the report path, and each finding is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_public_item(file: &SourceFile, item: &Item, findings: &mut Vec<Finding>) {
    match item {
        Item::Mod(item_mod) => analyse_public_module_item(file, item_mod, findings),
        Item::Struct(item_struct) => {
            analyse_public_named_item_doc(
                file,
                PublicItemDoc {
                    visibility: &item_struct.vis,
                    attrs: &item_struct.attrs,
                    name: item_struct.ident.to_string(),
                    span: item_struct.ident.span(),
                },
                findings,
            );
        }
        Item::Enum(item_enum) => {
            analyse_public_named_item_doc(
                file,
                PublicItemDoc {
                    visibility: &item_enum.vis,
                    attrs: &item_enum.attrs,
                    name: item_enum.ident.to_string(),
                    span: item_enum.ident.span(),
                },
                findings,
            );
        }
        Item::Trait(item_trait) => {
            analyse_public_named_item_doc(
                file,
                PublicItemDoc {
                    visibility: &item_trait.vis,
                    attrs: &item_trait.attrs,
                    name: item_trait.ident.to_string(),
                    span: item_trait.ident.span(),
                },
                findings,
            );
        }
        _ => {}
    }
}

/// Check an inline module's own doc and then each item inside it; a `mod name;` declaration with no body is skipped.
///
/// `item_mod` is the module item, `file` supplies the report path, and each finding is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_public_module_item(
    file: &SourceFile,
    item_mod: &syn::ItemMod,
    findings: &mut Vec<Finding>,
) {
    if item_mod.content.is_some() {
        analyse_public_named_item_doc(
            file,
            PublicItemDoc {
                visibility: &item_mod.vis,
                attrs: &item_mod.attrs,
                name: item_mod.ident.to_string(),
                span: item_mod.ident.span(),
            },
            findings,
        );
    }
    if let Some((_, items)) = &item_mod.content {
        for nested in items {
            analyse_public_item(file, nested, findings);
        }
    }
}

pub(crate) struct PublicItemDoc<'a> {
    pub(crate) visibility: &'a Visibility,
    pub(crate) attrs: &'a [syn::Attribute],
    pub(crate) name: String,
    pub(crate) span: proc_macro2::Span,
}

/// Report a named item that is externally public yet carries no doc attribute.
///
/// `item` holds the visibility, attributes, name and name span to judge; `file` gives the report path, and a finding goes to `findings`.
/// Returns unit.
pub(crate) fn analyse_public_named_item_doc(
    file: &SourceFile,
    item: PublicItemDoc<'_>,
    findings: &mut Vec<Finding>,
) {
    if is_externally_public(item.visibility) && !has_doc_attr(item.attrs) {
        push_missing_public_item_doc(file, item.name, item.span, findings);
    }
}

/// Append one advisory `docs.missing-public-doc` finding asking for a one-line intent description above a public item.
///
/// `name` is the item's name, shown in the message and used as the finding's symbol; `span` gives the reported line.
/// `file` supplies the report path, and the finding is pushed onto `findings`.
/// Returns unit.
pub(crate) fn push_missing_public_item_doc(
    file: &SourceFile,
    name: String,
    span: proc_macro2::Span,
    findings: &mut Vec<Finding>,
) {
    findings.push(Finding::new(FindingDescriptor {
        rule_id: "docs.missing-public-doc".to_string(),
        message: format!(
            "Public item `{name}` needs a brief intent description above its declaration (one plain-English line, not a restatement of the type)."
        ),
        file_path: file.display_path.clone(),
        line: Some(line_from_span(span.start())),
        severity: Severity::Advisory,
        pillar: Pillar::Documentation,
        confidence: Confidence::Medium,
        symbol: Some(name),
        remediation: Some(
            "Add a one-line `/// Description.` above the declaration. This rule wants content, not boilerplate - if your project policy is 'no comments', that policy is about avoiding comments that restate code, not about removing documentation. The description should answer 'what is this for, what does it represent, what should the caller know'."
                .to_string(),
        ),
        metadata: json!({}),
    }));
}

/// Collect trait methods that carry a default body, for the size and complexity rules only.
///
/// `ast` is the parsed file whose traits, inline modules included, are walked; `source` is its text, split into lines for the blocks.
/// Returns one block per default method in item order; empty when no trait has a default body.
pub(crate) fn rust_trait_default_blocks(ast: &syn::File, source: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = source.lines().collect();
    let mut blocks = Vec::new();
    for item in &ast.items {
        collect_trait_default_blocks(item, &lines, false, &mut blocks);
    }
    blocks
}

/// Walk traits and inline modules for default method bodies, carrying a `#[cfg(test)]` module's or trait's test context down.
///
/// `item` is the item to inspect, `lines` holds the file's source lines, and `test_context` says whether an enclosing module is test code.
/// Each default method found is pushed onto `blocks`.
/// Returns unit.
fn collect_trait_default_blocks(
    item: &Item,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    match item {
        Item::Trait(item_trait) => {
            let test_context = test_context || has_cfg_test_attr(&item_trait.attrs);
            for trait_item in &item_trait.items {
                // A required method has no body to measure.
                if let syn::TraitItem::Fn(syn::TraitItemFn {
                    attrs,
                    sig,
                    default: Some(body),
                    ..
                }) = trait_item
                {
                    blocks.push(function_block_from_parts(FunctionBlockParts {
                        lines,
                        name: sig.ident.to_string(),
                        param_count: count_params(&sig.inputs),
                        visibility: &item_trait.vis,
                        attrs,
                        test_context,
                        is_async: sig.asyncness.is_some(),
                        output: &sig.output,
                        name_start: sig.ident.span().start(),
                        block_end: body.span().end(),
                        block: body,
                    }));
                }
            }
        }
        Item::Mod(item_mod) => {
            if let Some((_, items)) = &item_mod.content {
                let nested_test_context = test_context || is_test_module(item_mod);
                for nested in items {
                    collect_trait_default_blocks(nested, lines, nested_test_context, blocks);
                }
            }
        }
        _ => {}
    }
}

/// Collect every method that a trait declares, for the documentation rules. A required method is its signature without a body.
///
/// `ast` is the parsed file whose traits, inline modules included, are walked; `source` is its text, split into lines for the blocks.
/// Returns one block per method in item order, public when its trait is; empty when the file declares no trait method.
/// Each is named like `Store::get`, so that a finding names its trait and a baseline can tell it from the other functions called `get`.
pub(crate) fn rust_trait_method_blocks(ast: &syn::File, source: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = source.lines().collect();
    let mut blocks = Vec::new();
    collect_trait_method_blocks(&ast.items, &lines, false, &mut blocks);
    blocks
}

/// Walk traits and inline modules for declared methods, carrying a `#[cfg(test)]` module's or trait's test context down.
///
/// `items` are the items to inspect, `lines` holds the file's source lines, and `test_context` says whether an enclosing module is test code.
/// Each method found is pushed onto `blocks`.
/// Returns unit.
fn collect_trait_method_blocks(
    items: &[Item],
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    let no_body = syn::Block {
        brace_token: syn::token::Brace::default(),
        stmts: Vec::new(),
    };
    for item in items {
        match item {
            Item::Trait(item_trait) => {
                let test_context = test_context || has_cfg_test_attr(&item_trait.attrs);
                for trait_item in &item_trait.items {
                    let syn::TraitItem::Fn(method) = trait_item else {
                        continue;
                    };
                    blocks.push(function_block_from_parts(FunctionBlockParts {
                        lines,
                        name: format!("{}::{}", item_trait.ident, method.sig.ident),
                        param_count: count_params(&method.sig.inputs),
                        visibility: &item_trait.vis,
                        attrs: &method.attrs,
                        test_context,
                        is_async: method.sig.asyncness.is_some(),
                        output: &method.sig.output,
                        name_start: method.sig.ident.span().start(),
                        block_end: method.span().end(),
                        block: method.default.as_ref().unwrap_or(&no_body),
                    }));
                }
            }
            Item::Mod(item_mod) => {
                if let Some((_, nested)) = &item_mod.content {
                    let test_context = test_context || is_test_module(item_mod);
                    collect_trait_method_blocks(nested, lines, test_context, blocks);
                }
            }
            _ => {}
        }
    }
}

/// Collect closures assigned to `const` items, such as `const AREA: fn() -> u32 = || { ... };`, which the size and
/// complexity rules measure like functions (FAMILY-CONTRACT section 12, search `closure assigned to a const item`).
///
/// `ast` is the parsed file whose `const` items, inline modules included, are walked; `source` is its text, split into lines.
/// Returns one block per block-bodied closure in item order; empty when there is none.
pub(crate) fn rust_const_closure_blocks(ast: &syn::File, source: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = source.lines().collect();
    let mut blocks = Vec::new();
    for item in &ast.items {
        collect_const_closure_blocks(item, &lines, false, &mut blocks);
    }
    blocks
}

/// Walk `const` items and inline modules for closures with a block body, carrying a `#[cfg(test)]` module's test context down.
/// An expression-bodied closure has no body block to measure, so it is not collected.
///
/// `item` is the item to inspect, `lines` holds the file's source lines, and `test_context` says whether an enclosing module is test code.
/// Each measured closure is pushed onto `blocks`.
/// Returns unit.
fn collect_const_closure_blocks(
    item: &Item,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    match item {
        Item::Const(item_const) => {
            let syn::Expr::Closure(closure) = item_const.expr.as_ref() else {
                return;
            };
            let syn::Expr::Block(body) = closure.body.as_ref() else {
                return;
            };
            blocks.push(function_block_from_parts(FunctionBlockParts {
                lines,
                name: item_const.ident.to_string(),
                param_count: closure.inputs.len(),
                visibility: &item_const.vis,
                attrs: &item_const.attrs,
                test_context,
                is_async: closure.asyncness.is_some(),
                output: &closure.output,
                name_start: item_const.ident.span().start(),
                block_end: body.span().end(),
                block: &body.block,
            }));
        }
        Item::Mod(item_mod) => {
            if let Some((_, items)) = &item_mod.content {
                let nested_test_context = test_context || is_test_module(item_mod);
                for nested in items {
                    collect_const_closure_blocks(nested, lines, nested_test_context, blocks);
                }
            }
        }
        _ => {}
    }
}

/// Collect closures assigned to `const` and `static` items, such as `const DOUBLE: fn(u32) -> u32 = |n| n * 2;`, as
/// callables for the documentation rules, which check them only under a rule's `everyCallable` switch. Each block's
/// body is the closure's signature written as a `fn`, so the rules read its parameters and return type as a fn's.
///
/// `ast` is the parsed file whose `const` and `static` items, inline modules included, are walked; `source` is its text, split into lines.
/// Returns one block per assigned closure in item order; empty when there is none.
pub(crate) fn rust_closure_item_blocks(ast: &syn::File, source: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = source.lines().collect();
    let mut blocks = Vec::new();
    for item in &ast.items {
        collect_closure_item_blocks(item, &lines, false, &mut blocks);
    }
    blocks
}

/// Walk `const` and `static` items and inline modules for assigned closures, whether expression- or block-bodied.
/// A `#[cfg(test)]` module's test context is carried down to the closures inside it.
///
/// `item` is the item to inspect, `lines` holds the file's source lines, and `test_context` says whether an enclosing module is test code.
/// Each closure found is pushed onto `blocks` with its body replaced by the closure's signature written as a `fn`.
/// Returns unit.
fn collect_closure_item_blocks(
    item: &Item,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    if let Item::Mod(item_mod) = item {
        collect_module_closure_blocks(item_mod, lines, test_context, blocks);
        return;
    }
    let (ident, visibility, attrs, item_type, expr) = match item {
        Item::Const(item) => (&item.ident, &item.vis, &item.attrs, &item.ty, &item.expr),
        Item::Static(item) => (&item.ident, &item.vis, &item.attrs, &item.ty, &item.expr),
        _ => return,
    };
    let Some(closure) = assigned_closure(expr) else {
        return;
    };
    let written_type = closure_return_type(closure, item_type);
    let output = written_type.map_or(ReturnType::Default, |written| {
        ReturnType::Type(Default::default(), Box::new(written.clone()))
    });
    let empty_body = syn::Block {
        brace_token: Default::default(),
        stmts: Vec::new(),
    };
    let mut block = function_block_from_parts(FunctionBlockParts {
        lines,
        name: ident.to_string(),
        param_count: closure.inputs.len(),
        visibility,
        attrs,
        test_context,
        is_async: closure.asyncness.is_some(),
        output: &output,
        name_start: ident.span().start(),
        block_end: expr.span().end(),
        block: &empty_body,
    });
    block.body = closure_signature_text(&block.name, closure, written_type, lines);
    blocks.push(block);
}

/// Walk an inline module's items for assigned closures; a `#[cfg(test)]` module marks everything inside it as test code.
///
/// `item_mod` is the module, skipped without an inline body; `lines` holds the source lines; `test_context` is the outer test context.
/// Closures found are pushed onto `blocks`.
/// Returns unit.
fn collect_module_closure_blocks(
    item_mod: &syn::ItemMod,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    if let Some((_, items)) = &item_mod.content {
        let nested_test_context = test_context || is_test_module(item_mod);
        for nested in items {
            collect_closure_item_blocks(nested, lines, nested_test_context, blocks);
        }
    }
}

/// The closure an item's value is, seen through `&` and parentheses (`static F: &dyn Fn() = &|| {};`).
///
/// Returns the closure that `expr` is or wraps, or `None` when the value is any other expression.
fn assigned_closure(expr: &syn::Expr) -> Option<&syn::ExprClosure> {
    match expr {
        syn::Expr::Closure(closure) => Some(closure),
        syn::Expr::Reference(reference) => assigned_closure(&reference.expr),
        syn::Expr::Paren(paren) => assigned_closure(&paren.expr),
        _ => None,
    }
}

/// The closure's written return type, else the one its item type declares, such as `u32` in `fn(u32) -> u32` or
/// `bool` in `&dyn Fn(&str) -> bool`; `None` when neither declares one.
///
/// Returns the type after the arrow of `closure` if written, else the output `item_type` declares, or `None` when neither has one.
fn closure_return_type<'a>(
    closure: &'a syn::ExprClosure,
    item_type: &'a syn::Type,
) -> Option<&'a syn::Type> {
    written_return_type(&closure.output).or_else(|| callable_type_output(item_type))
}

/// The return type a fn-pointer or `Fn`-trait-object type declares, seen through `&` and parentheses.
///
/// Returns the type after the arrow of a fn-pointer or `Fn`-style `item_type`; `None` for any other type or an omitted output.
fn callable_type_output(item_type: &syn::Type) -> Option<&syn::Type> {
    match item_type {
        syn::Type::FnPtr(function) => written_return_type(&function.output),
        syn::Type::Reference(reference) => callable_type_output(&reference.elem),
        syn::Type::Paren(paren) => callable_type_output(&paren.elem),
        syn::Type::TraitObject(object) => trait_object_output(object).and_then(written_return_type),
        _ => None,
    }
}

/// The type an output writes after its arrow; None for an omitted output.
///
/// Returns the type after the arrow of `output`, or `None` when `output` has no arrow.
fn written_return_type(output: &ReturnType) -> Option<&syn::Type> {
    match output {
        ReturnType::Type(_, returned) => Some(returned.as_ref()),
        ReturnType::Default => None,
    }
}

/// The output of the first bound written with parenthesized arguments, such as `Fn(&str) -> bool`.
///
/// Returns the output of the first bound in `object` with parenthesized arguments, possibly an omitted one; `None` when there is none.
fn trait_object_output(object: &syn::TypeTraitObject) -> Option<&ReturnType> {
    object.bounds.iter().find_map(|bound| {
        let syn::TypeParamBound::Trait(bound) = bound else {
            return None;
        };
        match &bound.path.segments.last()?.arguments {
            syn::PathArguments::Parenthesized(arguments) => Some(&arguments.output),
            _ => None,
        }
    })
}

/// Write the closure's signature as `fn NAME(count: _) -> u32 {}`: each named parameter as `name: _`, any other
/// pattern as `_: _`, and the return type in its source text.
///
/// `name` is the item's name and `closure` supplies the parameters; `returned` is the return type to print, if any.
/// `lines` holds the file's source lines, from which the return type's text is copied.
/// Returns the signature text with an empty body, and without a `->` part when `returned` is `None`.
fn closure_signature_text(
    name: &str,
    closure: &syn::ExprClosure,
    returned: Option<&syn::Type>,
    lines: &[&str],
) -> String {
    let params: Vec<String> = closure
        .inputs
        .iter()
        .map(|input| format!("{}: _", closure_param_name(input)))
        .collect();
    let output = returned
        .map(|returned| format!(" -> {}", span_source_text(lines, returned.span())))
        .unwrap_or_default();
    format!("fn {name}({}){output} {{}}", params.join(", "))
}

/// The name a closure parameter binds, or `_` for a destructuring or wildcard pattern.
///
/// Returns the identifier that `input` binds, looking through a type annotation, or `_` for any other pattern.
fn closure_param_name(input: &syn::Pat) -> String {
    let pattern = match input {
        syn::Pat::Type(typed) => typed.pat.as_ref(),
        other => other,
    };
    match pattern {
        syn::Pat::Ident(binding) => binding.ident.to_string(),
        _ => "_".to_string(),
    }
}

/// The source text a span covers, read from the file's lines; a multi-line span's lines are joined with spaces.
///
/// Returns the text of `lines` that `span` covers, columns counted in characters; a line outside `lines` is skipped, so the text may be empty.
fn span_source_text(lines: &[&str], span: proc_macro2::Span) -> String {
    let (start, end) = (span.start(), span.end());
    let mut parts = Vec::new();
    for number in start.line..=end.line {
        let Some(line) = number.checked_sub(1).and_then(|index| lines.get(index)) else {
            continue;
        };
        let first_column = if number == start.line {
            start.column
        } else {
            0
        };
        let end_column = if number == end.line {
            end.column
        } else {
            usize::MAX
        };
        parts.push(
            line.chars()
                .skip(first_column)
                .take(end_column.saturating_sub(first_column))
                .collect::<String>(),
        );
    }
    parts.join(" ")
}

/// Collect a parsed file's free functions and impl methods as the blocks that the function-level rules check.
///
/// `ast` is the parsed file and `source` is its text, split into lines for the blocks.
/// Returns one block per function or method in item order; empty when the file has none.
pub(crate) fn rust_function_blocks(ast: &syn::File, source: &str) -> Vec<FunctionBlock> {
    let lines: Vec<&str> = source.lines().collect();
    let mut blocks = Vec::new();

    for item in &ast.items {
        collect_function_blocks(item, &lines, false, &mut blocks);
    }

    if blocks
        .iter()
        .any(|block| block.ignore_comment_line.is_some())
    {
        // A line that starts with // can still be inside a string or a block comment.
        let masked = strip_rust_string_literals(source);
        let masked_lines: Vec<_> = masked.lines().collect();
        let reasons: std::collections::BTreeSet<_> = extract_rust_comments(&masked)
            .into_iter()
            .filter(|comment| {
                let lexeme = &masked[comment.span.clone()];
                let line = masked_lines[comment.line - 1].trim_start();
                lexeme.starts_with("//")
                    && (line == lexeme.trim_end_matches('\r') || line.starts_with("#[ignore]"))
            })
            .map(|comment| comment.line)
            .collect();
        for block in &mut blocks {
            if let Some(line) = block.ignore_comment_line.take() {
                block.ignore_without_reason = !reasons.contains(&line);
            }
        }
    }

    blocks
}

/// Add the function blocks for one item: a free function, each method of an impl block, or the contents of a module.
///
/// `item` is the item to inspect, and other item kinds add nothing; a module goes to `collect_module_function_blocks`.
/// `lines` holds the file's source lines, `test_context` says whether an enclosing module is test code, and blocks are pushed onto `blocks`.
/// Returns unit.
pub(crate) fn collect_function_blocks(
    item: &Item,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    match item {
        Item::Fn(item_fn) => push_item_function_block(item_fn, lines, test_context, blocks),
        Item::Impl(item_impl) => push_impl_function_blocks(item_impl, lines, test_context, blocks),
        Item::Mod(item_mod) => {
            collect_module_function_blocks(item_mod, lines, test_context, blocks)
        }
        _ => {}
    }
}

/// Build a standalone function record so the user's findings point to that function's declaration.
///
/// `item_fn` is the parsed function, `lines` holds the file's source lines, and `test_context` says whether an enclosing module is test code.
/// The record is pushed onto `blocks`.
/// Returns unit.
pub(crate) fn push_item_function_block(
    item_fn: &syn::ItemFn,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    blocks.push(function_block_from_parts(FunctionBlockParts {
        lines,
        name: item_fn.sig.ident.to_string(),
        param_count: count_params(&item_fn.sig.inputs),
        visibility: &item_fn.vis,
        attrs: &item_fn.attrs,
        test_context,
        is_async: item_fn.sig.asyncness.is_some(),
        output: &item_fn.sig.output,
        name_start: item_fn.sig.ident.span().start(),
        block_end: item_fn.block.span().end(),
        block: &item_fn.block,
    }));
}

/// Collect implementation methods before the user's function-level checks run.
///
/// `item_impl` is the impl block; its methods are test code when `test_context` is set or the impl has a test or `cfg(test)` attribute.
/// `lines` holds the file's source lines, and one record per method is pushed onto `blocks`.
/// Returns unit.
pub(crate) fn push_impl_function_blocks(
    item_impl: &syn::ItemImpl,
    lines: &[&str],
    test_context: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    let impl_test_context =
        test_context || has_test_attr(&item_impl.attrs) || has_cfg_test_attr(&item_impl.attrs);
    for impl_item in &item_impl.items {
        // Only parsed method bodies enter function-level naming checks.
        if let ImplItem::Fn(method) = impl_item {
            push_impl_method_function_block(
                method,
                lines,
                impl_test_context,
                item_impl.trait_.is_some(),
                blocks,
            );
        }
    }
}

/// Build a method record while preserving its declaration as the report anchor.
///
/// `is_trait_impl` leaves parameter-count advice on the trait that owns the signature.
/// `method` is the parsed impl method, `lines` holds the file's source lines, and `test_context` says whether its impl is test code.
/// The record is pushed onto `blocks`.
/// Returns unit.
pub(crate) fn push_impl_method_function_block(
    method: &syn::ImplItemFn,
    lines: &[&str],
    test_context: bool,
    is_trait_impl: bool,
    blocks: &mut Vec<FunctionBlock>,
) {
    let mut block = function_block_from_parts(FunctionBlockParts {
        lines,
        name: method.sig.ident.to_string(),
        param_count: count_params(&method.sig.inputs),
        visibility: &method.vis,
        attrs: &method.attrs,
        test_context,
        is_async: method.sig.asyncness.is_some(),
        output: &method.sig.output,
        name_start: method.sig.ident.span().start(),
        block_end: method.block.span().end(),
        block: &method.block,
    });
    block.is_trait_impl = is_trait_impl;
    blocks.push(block);
}
