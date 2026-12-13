//! `security.jwt-verify-bypass` reports disabled signature checks and unverified JWT claim use.
//!
//! Turning off validation always reports. For decode-only calls, the rule looks for a direct binding and follows it within its block.
//! That lets a service log a decoded value or read a header to choose a key before checking the same token.
//! A verifier must match the original input and guard the path before the rule treats later uses as verified.

use super::security_scopes::{
    call_path_idents, function_scopes, macro_name, node_line, pattern_ident, pattern_names,
    single_ident, ScopeValues,
};
use super::*;
use std::collections::BTreeSet;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Decode-only methods, which return claims without checking the signature.
const DECODE_ONLY_METHODS: &[&str] = &["deserialize_claims_unchecked"];
/// Methods that verify a token's signature.
const VERIFY_METHODS: &[&str] = &["verify_token", "verify_with_key", "verify_with_store"];
/// String methods that can change the token's contents. Reads such as `as_str()` and capacity changes keep its identity.
const TOKEN_MUTATORS: &[&str] = &[
    "clear",
    "clone_from",
    "drain",
    "extend",
    "extend_from_within",
    "insert",
    "insert_str",
    "make_ascii_lowercase",
    "make_ascii_uppercase",
    "pop",
    "push",
    "push_str",
    "remove",
    "replace_range",
    "retain",
    "split_off",
    "truncate",
];
/// Macros that only log or print their arguments.
const LOG_MACROS: &[&str] = &[
    "debug", "eprint", "eprintln", "error", "event", "info", "log", "print", "println", "trace",
    "warn",
];
/// What the finding tells the user to do instead.
const REMEDIATION: &str = "Decode with `jsonwebtoken::decode()` and a `Validation` that keeps signature checks on and lists the \
expected algorithms; read unverified data only through `decode_header()` to choose the key, or to log it.";

/// Report JWT signature checks turned off, and claims decoded without a signature check and used beyond logging.
///
/// `file` supplies the displayed path and `ast` is the parsed file; each reported call adds one finding to `findings`.
/// Returns unit.
pub(crate) fn analyse_jwt_verify_bypass(
    file: &SourceFile,
    ast: &syn::File,
    findings: &mut Vec<Finding>,
) {
    for scope in function_scopes(ast) {
        let mut calls = JwtCalls::default();
        calls.visit_block(scope.body);
        for (line, api) in &calls.disabled {
            findings.push(jwt_finding(
                file,
                *line,
                api,
                format!("`{api}` turns JWT signature verification off, so a token with any signature passes."),
            ));
        }
        if calls.decode_only.is_empty() {
            // Explicit disablement findings are already recorded. Only a decode needs binding evidence.
            continue;
        }
        let values = ScopeValues::with_mutating_methods(&scope, TOKEN_MUTATORS);
        for decode in &calls.decode_only {
            let mut finder = BindingFinder {
                decode,
                values: &values,
                allow_verification_exemption: calls.disabled.is_empty(),
                suppress_decode_finding: None,
            };
            finder.visit_block(scope.body);
            if finder.suppress_decode_finding != Some(true) {
                findings.push(jwt_finding(
                    file,
                    decode.line,
                    &decode.api,
                    format!(
                        "`{}(...)` reads JWT claims without verifying the signature, and this code uses them beyond logging.",
                        decode.api
                    ),
                ));
            }
        }
    }
}

/// The decode-only call's span, report line, API and token expression.
struct DecodeOnly<'ast> {
    span: proc_macro2::Span,
    line: usize,
    api: String,
    token: Option<&'ast syn::Expr>,
}

/// The JWT calls one scope makes.
#[derive(Default)]
struct JwtCalls<'ast> {
    disabled: Vec<(usize, String)>,
    decode_only: Vec<DecodeOnly<'ast>>,
}

impl<'ast> Visit<'ast> for JwtCalls<'ast> {
    /// Leaves nested items to their own scopes.
    ///
    /// `_item` is the nested item, which is not read.
    /// Returns unit.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Records a signature check turned off or a decode-only method.
    ///
    /// `call` is the method call, read before its receiver and arguments are visited.
    /// Returns unit.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        let line = node_line(&call.method);
        if method == "insecure_disable_signature_validation" {
            self.disabled.push((line, format!("{method}()")));
        } else if DECODE_ONLY_METHODS.contains(&method.as_str()) {
            self.decode_only.push(DecodeOnly {
                span: call.span(),
                line,
                api: method,
                token: Some(&call.receiver),
            });
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    /// Records a decode-only function call.
    ///
    /// `call` is the call expression, read before its function and arguments are visited.
    /// Returns unit.
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let idents = call_path_idents(call);
        if is_decode_only_function(&idents) {
            self.decode_only.push(DecodeOnly {
                span: call.span(),
                line: node_line(call),
                api: idents.join("::"),
                token: call.args.first(),
            });
        }
        syn::visit::visit_expr_call(self, call);
    }

    /// Records `validation.validate_signature = false`.
    ///
    /// `assign` is the assignment, read before both sides are visited.
    /// Returns unit.
    fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
        let sets_field = matches!(
            assign.left.as_ref(),
            syn::Expr::Field(field) if matches!(&field.member, syn::Member::Named(name) if name == "validate_signature")
        );
        let to_false = matches!(
            assign.right.as_ref(),
            syn::Expr::Lit(literal) if matches!(&literal.lit, syn::Lit::Bool(value) if !value.value)
        );
        if sets_field && to_false {
            self.disabled
                .push((node_line(assign), "validate_signature = false".to_string()));
        }
        syn::visit::visit_expr_assign(self, assign);
    }
}

/// Say whether a call path names a function that decodes a token without checking its signature.
///
/// `path` holds the identifiers of the call path, ending with the function name.
/// Returns true for `jsonwebtoken`'s `dangerous_insecure_decode` and `dangerous_unsafe_decode` spellings and
/// `insecure_decode`, and for `parse_unverified` called on the `jwt` crate's `Token`.
/// Another type's or module's `parse_unverified`, such as `packet::parse_unverified`, is not a JWT decode.
fn is_decode_only_function(path: &[String]) -> bool {
    let Some((name, qualifier)) = path.split_last() else {
        return false;
    };
    (name.starts_with("dangerous") && name.contains("decode"))
        || name == "insecure_decode"
        || (name == "parse_unverified"
            && qualifier
                .iter()
                .any(|segment| segment == "Token" || segment == "jwt"))
}

/// Say whether a method call is jwt-compact's verifying `validator(...).validate(...)`.
///
/// `call` is the method call.
/// Returns true when a `validate` call's receiver is a `validator` call.
fn is_jwt_compact_validation(call: &syn::ExprMethodCall) -> bool {
    call.method == "validate"
        && matches!(call.receiver.as_ref(), syn::Expr::MethodCall(receiver) if receiver.method == "validator")
}

/// Checks the statements following a direct binding of the decode result.
///
/// A signature-disable call in the same function prevents a later verifier from counting as evidence.
/// The decode still needs a finding if there is no direct binding to follow.
struct BindingFinder<'a, 'ast> {
    decode: &'a DecodeOnly<'ast>,
    values: &'a ScopeValues<'ast>,
    allow_verification_exemption: bool,
    suppress_decode_finding: Option<bool>,
}

impl BindingFinder<'_, '_> {
    /// See whether a later statement proves that verification of this same token succeeded.
    ///
    /// Returns true when the `statement` requires a recognised verifier to succeed on the original token.
    fn verifies_token(&self, statement: &syn::Stmt) -> bool {
        let Some(token) = self.decode.token else {
            return false;
        };
        let expression = match statement {
            syn::Stmt::Local(local) => local.init.as_ref().map(|init| init.expr.as_ref()),
            syn::Stmt::Expr(expr, _) => Some(expr),
            _ => None,
        };
        let Some(checked) =
            expression.and_then(|expr| checked_token(expr, &self.decode.api, false))
        else {
            return false;
        };
        let (token, checked) = (borrowed_name(token), borrowed_name(checked));
        // Shadowing, assignment and in-place edits can all change which token this name holds.
        let write = self.values.reaching_write(token);
        write.is_some()
            && single_ident(token).is_some_and(|name| {
                single_ident(checked).as_ref() == Some(&name)
                    && self.values.reaching_write(checked) == write
            })
    }
}

impl<'ast> Visit<'ast> for BindingFinder<'_, 'ast> {
    /// Leaves nested items to their own scopes.
    ///
    /// `_item` is the nested item, which is not read.
    /// Returns unit.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Find the decode binding in this `block` and inspect uses until a verified boundary.
    ///
    /// Returns unit. If the binding is in a nested block, it is assessed when that block is visited.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        if self.suppress_decode_finding.is_some() {
            return;
        }
        for (index, statement) in block.stmts.iter().enumerate() {
            let syn::Stmt::Local(local) = statement else {
                continue;
            };
            let Some(init) = &local.init else {
                continue;
            };
            if !binds_decode(&init.expr, self.decode.span) {
                continue;
            }
            let later = &block.stmts[index + 1..];
            let checked = later
                .iter()
                .position(|stmt| self.allow_verification_exemption && self.verifies_token(stmt));
            let mut uses = NameUses {
                names: pattern_names(&local.pat),
                allow_header: checked.is_some() && pattern_ident(&local.pat).is_some(),
                non_exempt_uses: 0,
            };
            // The verifying statement can itself use unverified claims, for example while building its arguments.
            for statement in &later[..checked.map_or(later.len(), |index| index + 1)] {
                uses.visit_stmt(statement);
                if uses.non_exempt_uses > 0 {
                    break;
                }
                // A later `let` of the same name hides the decode result from the statements below it.
                if let syn::Stmt::Local(rebinding) = statement {
                    for name in pattern_names(&rebinding.pat) {
                        uses.names.remove(&name);
                    }
                }
            }
            self.suppress_decode_finding = Some(uses.non_exempt_uses == 0);
            return;
        }
        syn::visit::visit_block(self, block);
    }
}

/// Look through borrows of a token to the expression that names it, so `&token` and `token.as_str()` match `token`.
///
/// `expr` is the token a decode or a verifier takes.
/// Returns the innermost expression under `&`, parentheses and `as_str()`, or `expr` itself when it has none.
fn borrowed_name(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        expr = match expr {
            syn::Expr::Reference(reference) => &reference.expr,
            syn::Expr::Paren(paren) => &paren.expr,
            syn::Expr::Group(group) => &group.expr,
            syn::Expr::MethodCall(call) if call.method == "as_str" && call.args.is_empty() => {
                &call.receiver
            }
            _ => return expr,
        };
    }
}

/// Check whether `expr` yields the decode at `span` through value-preserving wrappers.
fn binds_decode(expr: &syn::Expr, span: proc_macro2::Span) -> bool {
    let location = expr.span();
    if location.start() == span.start() && location.end() == span.end() {
        return true;
    }
    match expr {
        syn::Expr::Paren(inner) => binds_decode(&inner.expr, span),
        syn::Expr::Group(inner) => binds_decode(&inner.expr, span),
        syn::Expr::Try(inner) => binds_decode(&inner.expr, span),
        syn::Expr::MethodCall(call)
            if matches!(call.method.to_string().as_str(), "expect" | "ok" | "unwrap") =>
        {
            binds_decode(&call.receiver, span)
        }
        _ => false,
    }
}

/// Return the token of a recognised verification whose failure exits this statement's path.
///
/// `expr` is the statement expression, `api` identifies the decode, and `checked` records a surrounding
/// `?`, `unwrap()` or `expect()`. Returns `None` when the expression does not prove verification succeeded.
fn checked_token<'a>(expr: &'a syn::Expr, api: &str, checked: bool) -> Option<&'a syn::Expr> {
    match expr {
        syn::Expr::Paren(inner) => checked_token(&inner.expr, api, checked),
        syn::Expr::Group(inner) => checked_token(&inner.expr, api, checked),
        syn::Expr::Field(field) => checked_token(&field.base, api, checked),
        syn::Expr::Try(inner) => checked_token(&inner.expr, api, true),
        syn::Expr::MethodCall(call) => match call.method.to_string().as_str() {
            "expect" | "unwrap" => checked_token(&call.receiver, api, true),
            "ok" => checked_token(&call.receiver, api, checked),
            _ if checked => verifier_method_token(call, api),
            _ => None,
        },
        syn::Expr::Call(call) => {
            let path = call_path_idents(call);
            if path == ["Ok"] && call.args.len() == 1 {
                return checked_token(call.args.first()?, api, false);
            }
            (checked && path == ["jsonwebtoken", "decode"] && call.args.len() == 3)
                .then(|| call.args.first())
                .flatten()
        }
        _ => None,
    }
}

/// Read the token input of a verification `call` matching the decode `api`.
///
/// Returns the verified input for the recognised method shape, or `None`.
fn verifier_method_token<'a>(call: &'a syn::ExprMethodCall, api: &str) -> Option<&'a syn::Expr> {
    if api == "deserialize_claims_unchecked" && is_jwt_compact_validation(call) {
        return call.args.first();
    }
    (api.ends_with("parse_unverified")
        && VERIFY_METHODS.contains(&call.method.to_string().as_str()))
    .then_some(&*call.receiver)
}

/// Counts reads of the decode binding that need signature verification.
///
/// The visitor exempts logging and, when a later verifier covers the same token, direct header reads.
struct NameUses {
    names: BTreeSet<String>,
    allow_header: bool,
    non_exempt_uses: usize,
}

impl<'ast> Visit<'ast> for NameUses {
    /// Leaves nested items, which cannot read the function's locals.
    ///
    /// `_item` is the nested item, which is not read.
    /// Returns unit.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Counts a read of one of the names.
    ///
    /// `path` is a path expression.
    /// Returns unit.
    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        let local = path.qself.is_none() && path.path.segments.len() == 1;
        if local
            && path
                .path
                .segments
                .iter()
                .any(|segment| self.names.contains(&segment.ident.to_string()))
        {
            self.non_exempt_uses += 1;
        }
        syn::visit::visit_expr_path(self, path);
    }

    /// Skip a direct header `field` read when the same token is checked next.
    /// Returns unit after visiting any other field normally.
    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        let is_header = matches!(&field.member, syn::Member::Named(name) if name == "header");
        if self.allow_header && is_header && self.is_bound_name(&field.base) {
            return;
        }
        syn::visit::visit_expr_field(self, field);
    }

    /// Treat a direct header accessor `call` like a direct header field read.
    /// Returns unit after visiting any other call normally.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if self.allow_header
            && call.method == "header"
            && call.args.is_empty()
            && self.is_bound_name(&call.receiver)
        {
            return;
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    /// Counts the names a macro's tokens mention, unless the macro only logs or prints them.
    ///
    /// `mac` is the macro invocation.
    /// Returns unit.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if !LOG_MACROS.contains(&macro_name(mac).as_str()) {
            self.non_exempt_uses += token_mentions(mac.tokens.clone(), &self.names);
        }
        syn::visit::visit_macro(self, mac);
    }
}

impl NameUses {
    /// Return whether `expr` directly names a binding holding the decode result.
    fn is_bound_name(&self, expr: &syn::Expr) -> bool {
        single_ident(expr).is_some_and(|name| self.names.contains(&name))
    }
}

/// Count the identifier tokens in a macro body that are one of `names`.
///
/// `tokens` is the macro body and `names` the names to count.
/// Returns the number of matching identifier tokens, nested groups included.
fn token_mentions(tokens: proc_macro2::TokenStream, names: &BTreeSet<String>) -> usize {
    tokens
        .into_iter()
        .map(|token| match token {
            proc_macro2::TokenTree::Ident(ident) => usize::from(names.contains(&ident.to_string())),
            proc_macro2::TokenTree::Group(group) => token_mentions(group.stream(), names),
            _ => 0,
        })
        .sum()
}

/// Build the finding for one JWT signature check turned off or skipped.
///
/// `file` supplies the displayed path, `line` is the call's line, `api` is the call's spelling and `message` says what it skips.
/// Returns the `security.jwt-verify-bypass` finding with `api` in its metadata.
fn jwt_finding(file: &SourceFile, line: usize, api: &str, message: String) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: "security.jwt-verify-bypass".to_string(),
        message,
        file_path: file.display_path.clone(),
        line: Some(line),
        severity: Severity::Warning,
        pillar: Pillar::Security,
        confidence: Confidence::Medium,
        symbol: None,
        remediation: Some(REMEDIATION.to_string()),
        metadata: json!({ "api": api }),
    })
}
