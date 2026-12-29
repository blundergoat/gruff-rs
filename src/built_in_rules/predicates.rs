//! Shared Rust predicates translate parsed syntax into facts used by built-in rules.
//! Function-block construction and rule dispatch call these helpers after parsing,
//! keeping visibility, attributes, and naming decisions consistent across findings.

use super::*;

/// Tells whether an item has any explicit visibility, treating restricted forms such as `pub(crate)` as public.
///
/// `visibility` is the item's parsed visibility qualifier.
/// Returns false only for inherited visibility, so `pub`, `pub(crate)`, `pub(super)` and `pub(in path)` all return true.
pub(crate) fn is_public(visibility: &Visibility) -> bool {
    !matches!(visibility, Visibility::Inherited)
}

/// Strict counterpart to `is_public` - see `visibility_is_externally_public`.
///
/// `visibility` is the item's parsed visibility qualifier.
/// Returns true only for a bare `pub`; restricted forms such as `pub(crate)` and inherited visibility return false.
pub(crate) fn is_externally_public(visibility: &Visibility) -> bool {
    matches!(visibility, Visibility::Public(_))
}

/// Tells whether an item carries any `doc` attribute, the form `///` comments take after parsing.
///
/// `attrs` is the item's attribute list.
/// Returns true for any `doc` attribute, including a `doc(hidden)` one that holds no text, and false when there is none.
pub(crate) fn has_doc_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| attr.path().is_ident("doc"))
}

/// Detects an `ignore` attribute that gives no reason for skipping a test.
///
/// `attrs` are the function's parsed attributes.
/// Returns true when an `ignore` is bare, has empty parentheses, or sets a value other than a non-blank string.
/// Parentheses holding any tokens count as a reason, and false is returned when no `ignore` attribute is present.
pub(crate) fn has_ignore_without_reason(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .filter(|attr| attr.path().is_ident("ignore"))
        .any(|attr| match &attr.meta {
            syn::Meta::Path(_) => true,
            syn::Meta::List(list) => list.tokens.is_empty(),
            syn::Meta::NameValue(value) => match &value.value {
                syn::Expr::Lit(lit) => match &lit.lit {
                    syn::Lit::Str(reason) => reason.value().trim().is_empty(),
                    _ => true,
                },
                _ => true,
            },
        })
}

/// Finds the plain `//` comment that may give a reasonless `#[ignore]` its reason: beside that attribute, or directly above the item's attributes.
/// The line is only a candidate: the caller confirms it against the file's lexed comments.
///
/// `attrs` are the item's parsed attributes, and `lines` holds the original file's lines.
/// Returns the one-based line of the comment after `#[ignore]`, or else of the nearest nonempty comment in the unbroken run above.
/// A compiler annotation such as `//~ lint_name` gives no reason.
/// Returns None when there are no attributes, code precedes the first attribute on its line, or no such comment exists.
pub(crate) fn ignore_comment_candidate(attrs: &[syn::Attribute], lines: &[&str]) -> Option<usize> {
    let beside = attrs.iter().find_map(|attr| {
        let line = line_from_span(attr.span().start());
        let comment = lines
            .get(line - 1)?
            .trim_start()
            .strip_prefix("#[ignore]")?;
        let reason = comment.trim_start().strip_prefix("//")?;
        (!reason.starts_with(['/', '!', '~']) && !reason.trim().is_empty()).then_some(line)
    });
    if beside.is_some() {
        return beside;
    }
    let start = attrs.first()?.span().start();
    let (attribute_line, preceding) = lines.get(..start.line)?.split_last()?;
    if !attribute_line
        .chars()
        .take(start.column)
        .all(char::is_whitespace)
    {
        return None;
    }
    preceding
        .iter()
        .enumerate()
        .rev()
        .map_while(|(index, line)| {
            let comment = line.trim_start().strip_prefix("//")?;
            (!comment.starts_with(['/', '!'])).then_some((index + 1, comment))
        })
        .find_map(|(line, comment)| (!comment.trim().is_empty()).then_some(line))
}

/// Tells whether an identifier is one of the stock placeholder names `foo`, `bar`, `baz` or `qux`.
///
/// `name` is the identifier to test, compared exactly and case-sensitively.
/// Returns true only for those four names; configured extra placeholders are not consulted here.
pub(crate) fn is_placeholder_identifier(name: &str) -> bool {
    matches!(name, "foo" | "bar" | "baz" | "qux")
}
