//! Function rustdoc parsing supplies one attached-comment contract to block rules.
//! It uses the parser's function attributes to distinguish the user's outer
//! line comments, block comments and literal doc attributes from inner or detached documentation.

use super::*;

/// Point a public documentation finding at an ordinary line comment that the developer can convert in place.
///
/// `source` supplies the original lines. Returns unit after adjusting the message and remediation of matching `findings`.
pub(crate) fn suggest_converting_plain_comments(source: &str, findings: &mut [Finding]) {
    let mut missing = findings
        .iter_mut()
        .filter(|f| f.rule_id == "docs.missing-public-doc" && f.message.starts_with("Public "))
        .peekable();
    if missing.peek().is_none() {
        return;
    }
    let lines: Vec<_> = source.lines().collect();
    let masked = strip_rust_string_literals(source);
    let ordinary: BTreeSet<_> = extract_rust_comments(&masked)
        .into_iter()
        .filter(|comment| !comment.is_doc && !comment.text.is_empty())
        .map(|comment| comment.line)
        .collect();
    for finding in missing {
        let Some(previous) = finding.line.and_then(|line| line.checked_sub(1)) else {
            continue;
        };
        if ordinary.contains(&previous)
            && lines
                .get(previous.saturating_sub(1))
                .is_some_and(|line| line.trim_start().starts_with("//"))
        {
            let advice = "Turn the existing `//` comment into a `///` doc comment.";
            finding.message.push(' ');
            finding.message.push_str(advice);
            finding.remediation = Some(advice.into());
        }
    }
}

/// Attached outer rustdoc, normalized and shared by every function-level documentation rule.
///
/// `start_line` records where the user's attached outer documentation begins.
/// `text` is the normalized comment that each documentation rule checks for sections and prose.
/// `has_unread_text` is true when part of it comes from a macro such as `include_str!`, so what `text` lacks proves nothing.
#[derive(Clone)]
pub(crate) struct FunctionRustdoc {
    pub(crate) text: String,
    pub(crate) has_unread_text: bool,
    pub(crate) start_line: usize,
}

/// Report whether part of the rustdoc on `block` comes from a macro, so a section it seems to lack may be in the text we cannot read.
///
/// Returns false for a function whose rustdoc is all readable, and for one without rustdoc.
pub(crate) fn has_unread_rustdoc(block: &FunctionBlock) -> bool {
    block
        .rustdoc
        .as_ref()
        .is_some_and(|rustdoc| rustdoc.has_unread_text)
}

/// Source facts discovered once before a function enters block-level analysis.
/// The block start preserves existing finding locations, while rustdoc carries
/// normalized text and its real source line to every documentation rule.
pub(crate) struct FunctionSourceContext {
    pub(crate) block_start_index: usize,
    pub(crate) rustdoc: Option<FunctionRustdoc>,
}

/// Discover the existing block anchor and any supported rustdoc attached to this function.
///
/// `lines` holds the file's source lines, `attributes` the function's parsed attributes, and `function_index` its 0-based line index in `lines`.
/// Returns the block's start line index and the attached rustdoc, which is `None` when no supported doc comment is attached.
/// A `function_index` greater than the length of `lines` panics.
pub(crate) fn function_source_context(
    lines: &[&str],
    attributes: &[syn::Attribute],
    function_index: usize,
) -> FunctionSourceContext {
    FunctionSourceContext {
        block_start_index: function_block_start_index(lines, function_index),
        rustdoc: extract_attached_outer_rustdoc(lines, attributes),
    }
}

/// Anchor the block on the item's own first line while walking attached line docs, attributes, and spacing once.
///
/// `lines` holds the file's source lines and `function_index` is the function's 0-based line index; one greater than `lines.len()` panics.
/// Returns the 0-based index of the topmost non-blank line reached by walking up through `///` lines, attribute-opening lines and blanks.
/// Any other line stops the walk, including a multi-line attribute's closing line, and with nothing walked the result is `function_index`.
fn function_block_start_index(lines: &[&str], function_index: usize) -> usize {
    let mut start = function_index;

    // Attached prefix lines remain part of the block so a doc comment separated by spacing is still read.
    while start > 0 {
        let previous = lines[start - 1].trim();

        // A different item or ordinary comment ends the function's attached source prefix.
        if !(previous.starts_with("#[") || previous.starts_with("///") || previous.is_empty()) {
            break;
        }
        start -= 1;
    }

    // The walk above crosses the blank separator between two items, so it can stop on whitespace that
    // belongs to the function above this one. Reporting that line gives the user a finding pointing at
    // an empty line in someone else's function, which is neither triageable nor suppressible by line.
    while start < function_index && lines[start].trim().is_empty() {
        start += 1;
    }
    start
}

/// Extract normalized text and the first source line from supported attached rustdoc attributes.
///
/// `lines` holds the file's source lines, used to see how each attribute is written, and `attributes` are the function's parsed attributes.
/// Returns the supported doc texts joined with newlines and their smallest 1-based line, or `None` when no attribute is a supported doc comment.
/// A macro-valued attribute counts as documentation whose text could not be read.
fn extract_attached_outer_rustdoc(
    lines: &[&str],
    attributes: &[syn::Attribute],
) -> Option<FunctionRustdoc> {
    let mut text_parts = Vec::new();
    let mut start_line = None;
    let mut has_unread_text = false;

    // Parser attachment decides ownership, so docs belonging to another item never cross over.
    for attribute in attributes {
        let Some((attribute_line, text)) = supported_outer_rustdoc_attribute(lines, attribute)
        else {
            continue;
        };
        has_unread_text |= text.is_none();
        start_line =
            Some(start_line.map_or(attribute_line, |line: usize| line.min(attribute_line)));
        text_parts.extend(text);
    }

    // No supported source comment means the function remains undocumented for this milestone.
    let start_line = start_line?;
    Some(FunctionRustdoc {
        text: text_parts.join("\n"),
        has_unread_text,
        start_line,
    })
}

/// Accept an outer doc attribute, including the attributes Rust derives from doc comments.
///
/// `lines` provides the source bounds and `attribute` supplies its attachment, path and value.
/// Returns the attribute's 1-based line with its normalized doc text, which is `None` for `#[doc = include_str!("…")]` and other macros.
/// An outer `None` means an inner attribute, a different path, any other value or a span outside the source.
fn supported_outer_rustdoc_attribute(
    lines: &[&str],
    attribute: &syn::Attribute,
) -> Option<(usize, Option<String>)> {
    let attribute_line = line_from_span(attribute.span().start());

    // Missing source text can occur only for a synthetic span, which users cannot document here.
    lines.get(attribute_line.saturating_sub(1))?;
    if !matches!(attribute.style, syn::AttrStyle::Outer) || !attribute.path().is_ident("doc") {
        return None;
    }

    // Syn represents supported doc comments as a string-valued `doc` attribute.
    let syn::Meta::NameValue(name_value) = &attribute.meta else {
        return None;
    };

    // rustdoc shows a macro's text to readers, but only the compiler can expand it.
    if matches!(name_value.value, syn::Expr::Macro(_)) {
        return Some((attribute_line, None));
    }

    // A non-string attribute cannot carry the prose shown to a documentation-rule user.
    let syn::Expr::Lit(expression) = &name_value.value else {
        return None;
    };

    // Empty string content is still present rustdoc, matching Rust's own attachment semantics.
    let syn::Lit::Str(text) = &expression.lit else {
        return None;
    };
    let text = normalize_outer_rustdoc_text(&text.value());
    Some((attribute_line, Some(text)))
}

/// Normalize line and block rustdoc into the same plain text used by section and prose checks.
///
/// `text` is the doc string as the parser stores it.
/// Returns its lines trimmed, each without one leading `*`, joined with newlines and trimmed as a whole.
fn normalize_outer_rustdoc_text(text: &str) -> String {
    // One decorative leading star is removed from conventional block-rustdoc lines.
    text.lines()
        .map(|line| {
            let trimmed = line.trim();
            trimmed.strip_prefix('*').unwrap_or(trimmed).trim_start()
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// Strip `///`, `//!`, and `//` lines from `body` while keeping line count aligned for offset-based checks.
///
/// Used before signature-region regexes so rustdoc examples (such as `/// fn example(arg: i32) -> Result<()>`) are not mistaken for code.
/// Returns `body` with every line-comment line replaced by an empty line.
pub(crate) fn body_without_doc_comments(body: &str) -> String {
    body.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("///") || trimmed.starts_with("//!") || trimmed.starts_with("//")
            {
                ""
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Check whether `body` carries a frontend bridge attribute (`#[tauri::command]`, `#[command]`, `#[wasm_bindgen]`, or `#[pyfunction]`).
///
/// Bridge functions follow user-facing-summary rustdoc conventions rather than low-level Rust API doc style.
/// Returns `true` when one of those attributes (or `pyo3::pyfunction`) appears in `body`, and `false` otherwise.
pub(crate) fn has_frontend_bridge_attr(body: &str) -> bool {
    static BRIDGE_ATTR_REGEX: OnceLock<Regex> = OnceLock::new();
    static_regex(
        &BRIDGE_ATTR_REGEX,
        r"#\s*\[\s*(?:tauri\s*::\s*command|command|wasm_bindgen|pyfunction|pyo3\s*::\s*pyfunction)\b",
    )
    .is_match(body)
}

/// Extract parameter names from the signature of a function block, skipping `self` receivers and bare `_`.
///
/// Strips rustdoc and comment lines first so doc examples like `/// fn example(unrelated: i32)` cannot replace the real signature.
///
/// `body` is the function's source block, including doc and attribute lines.
/// Returns parameter names in signature order, or an empty vector when no `fn` header with balanced parentheses is found.
pub(crate) fn extract_param_names(body: &str) -> Vec<String> {
    let code = body_without_doc_comments(body);
    let Some(inside) = function_signature_params(&code) else {
        return Vec::new();
    };
    split_top_level_commas(inside)
        .into_iter()
        .filter_map(parameter_name)
        .collect()
}

/// Find the parameter list of the first `fn` header in `body`, skipping any `<...>` generic bounds.
///
/// Generic bounds such as `<F: FnMut(&syn::Ident)>` are skipped so parentheses inside bounds are not mistaken for parameters.
/// Returns the text between the parameter list's `(` and its matching `)`, or `None` when no `fn` header or balanced list exists.
fn function_signature_params(body: &str) -> Option<&str> {
    let fn_index = body.find("fn ")?;
    let after_fn = &body[fn_index..];
    let bytes = after_fn.as_bytes();
    let mut angle_depth = 0usize;
    let mut open_paren = None;
    // Skip generic parameter lists (including `Fn(...) -> R` bounds) before locating the function's own `(` parameter list.
    for (offset, &byte) in bytes.iter().enumerate() {
        if byte == b'<' {
            angle_depth += 1;
        } else if byte == b'>' && (offset == 0 || bytes[offset - 1] != b'-') {
            angle_depth = angle_depth.saturating_sub(1);
        } else if angle_depth == 0 && byte == b'(' {
            open_paren = Some(offset);
            break;
        } else if angle_depth == 0 && matches!(byte, b'{' | b';') {
            return None;
        }
    }
    let open_paren = open_paren?;
    let close = matching_close_paren_offset(after_fn, open_paren)?;
    Some(&after_fn[open_paren + 1..close])
}

/// Find the byte offset of the parenthesis that closes a parameter list.
///
/// `after_fn` is the source text from the `fn` keyword on and `open_paren` is the byte offset of the opening `(` in it.
/// Returns the offset of the matching `)` in `after_fn`, or `None` when the parentheses never balance; parentheses inside strings count too.
fn matching_close_paren_offset(after_fn: &str, open_paren: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (offset, byte) in after_fn.as_bytes().iter().enumerate().skip(open_paren) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split a parameter list into one chunk per parameter at the commas outside any nested brackets.
///
/// `inside` is the text between the parameter list's parentheses; angle, round, square and curly brackets raise the nesting depth.
/// Their closers lower it, never below zero, while a `->` arrow's `>` is ignored so `Fn(...) -> R` bounds keep their balance.
/// Returns every chunk untrimmed, including an empty last chunk after a trailing comma or for empty input.
fn split_top_level_commas(inside: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut previous = None;
    for character in inside.chars() {
        match character {
            '<' | '(' | '[' | '{' => {
                depth += 1;
                current.push(character);
            }
            '>' => {
                if previous != Some('-') && depth > 0 {
                    depth -= 1;
                }
                current.push(character);
            }
            ')' | ']' | '}' => {
                if depth > 0 {
                    depth -= 1;
                }
                current.push(character);
            }
            ',' if depth == 0 => {
                chunks.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
        previous = Some(character);
    }
    chunks.push(current);
    chunks
}

/// Pull the parameter name out of one chunk of a signature's parameter list.
///
/// `chunk` is one parameter as written, such as an optional `mut`, a name, and a type after a colon.
/// Returns the leading run of ASCII letters, digits and underscores before the colon, after stripping leading `mut` keywords and then `&` signs.
/// The `r#` of a raw name such as `r#type` is stripped too, because prose writes only `type`.
/// `None` means an empty chunk, a `self` receiver, a bare `_`, or text that starts with no such character.
fn parameter_name(chunk: String) -> Option<String> {
    let trimmed = chunk.trim();
    if trimmed.is_empty() || parameter_is_self(trimmed) || trimmed == "_" {
        return None;
    }
    let until_colon = trimmed
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .trim_start_matches("mut ")
        .trim_start_matches('&')
        .trim()
        .trim_start_matches("r#");
    let identifier: String = until_colon
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect();
    if identifier.is_empty() || identifier == "self" {
        None
    } else {
        Some(identifier)
    }
}

/// Report whether one parameter is a `self` receiver such as `self`, `mut self`, `&self`, `&mut self` or `self: Box<Self>`.
///
/// `trimmed` is the parameter text with surrounding whitespace removed.
/// Returns `true` when `self` follows any leading `&` and `mut` and is not followed by an ASCII letter, digit or underscore.
fn parameter_is_self(trimmed: &str) -> bool {
    let candidate = trimmed
        .trim_start_matches('&')
        .trim_start()
        .trim_start_matches("mut ")
        .trim_start();
    let rest = match candidate.strip_prefix("self") {
        Some(rest) => rest,
        None => return false,
    };
    match rest.chars().next() {
        Some(next) => !(next.is_ascii_alphanumeric() || next == '_'),
        None => true,
    }
}
