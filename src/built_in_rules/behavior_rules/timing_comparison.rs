//! `security.timing-safe-comparison` reports equality checks on computed MACs and hashes used like secrets.
//!
//! The rule follows evidence from a computation in the same body or a top-level helper in the same file.
//! A plain hash needs a secret-like name as well, so ordinary file checksum comparisons stay quiet.
//!
//! For example, the rule flags comparing bytes extracted from an HMAC result, while equality on the original constant-time output stays quiet.

use super::security_scopes::{
    call_path_idents, function_scopes, macro_arguments, macro_name, name_words, node_line,
    parameter_names, repeated_item_names, FnScope, LocalValue, ScopeValues,
};
use super::*;
use std::collections::BTreeMap;
use syn::visit::Visit;

/// Name words that make a plain-hash comparison a secret comparison, as in every port. `key` and `token` are left out:
/// they name cache keys and pagination tokens far more often than secrets.
const SECRET_WORDS: &[&str] = &[
    "auth",
    "credential",
    "csrf",
    "mac",
    "nonce",
    "otp",
    "password",
    "secret",
    "session",
    "sign",
    "signature",
];
/// Methods that turn a MAC or hasher object into its output.
const FINISHING_METHODS: &[&str] = &[
    "compute",
    "digest",
    "finalize",
    "finalize_fixed",
    "finalize_fixed_reset",
    "finalize_reset",
    "finish",
    "result",
    "sign",
];
/// Methods that hand back the same digest, or the same MAC or hasher object, unchanged.
const PASS_THROUGH_METHODS: &[&str] = &["clone", "expect", "unwrap"];
/// Methods that keep a MAC or hasher object while feeding it input.
const OBJECT_METHODS: &[&str] = &["chain", "chain_update", "map_err", "update"];
/// Methods whose result carries the same digest in another spelling or container.
const RECODING_METHODS: &[&str] = &[
    "as_bytes",
    "as_ref",
    "as_slice",
    "as_str",
    "encode_hex",
    "encode_hex_upper",
    "into",
    "into_bytes",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "to_hex",
    "to_lowercase",
    "to_owned",
    "to_string",
    "to_uppercase",
    "to_vec",
    "trim",
];
/// Encoder methods and functions that take the digest as their first argument, such as `STANDARD.encode(digest)`.
const ENCODING_NAMES: &[&str] = &["encode", "encode_config", "encode_upper", "hex_string"];
/// Hash type and module name prefixes besides the `sha` and `md` families.
const HASH_PREFIXES: &[&str] = &[
    "blake2",
    "groestl",
    "keccak",
    "ripemd",
    "sm3",
    "streebog",
    "whirlpool",
];
/// How many local names the rule follows from a comparison back to the value that computed it.
const MAX_NAME_HOPS: usize = 3;
/// What the finding tells the user to do instead.
const REMEDIATION: &str = "Verify MACs with `Mac::verify_slice()` or `ring::hmac::verify()`, and compare other secret digests with \
`subtle::ConstantTimeEq` or `constant_time_eq`, so the time taken does not reveal how many bytes matched.";

/// Distinguishes keyed evidence, including password-derived output, from a plain hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DigestKind {
    Hash,
    Mac,
}

/// A digest an expression carries, and whether it is still the `hmac` crate's output type, whose `==` runs in constant time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Digest {
    kind: DigestKind,
    constant_time: bool,
}

/// Mark a digest as taken out of its constant-time output type.
///
/// `digest` is the digest before recoding.
/// Returns the same kind with `constant_time` false.
fn recoded(digest: Digest) -> Digest {
    Digest {
        constant_time: false,
        ..digest
    }
}

/// Report each `==` or `!=` in `ast` that compares a computed MAC, or a computed hash beside a secret name.
///
/// `file` supplies the displayed path and `ast` is the parsed file; one finding per comparison goes to `findings`.
/// Returns unit.
pub(crate) fn analyse_timing_safe_comparison(
    file: &SourceFile,
    ast: &syn::File,
    findings: &mut Vec<Finding>,
) {
    let helpers = helper_digests(ast);
    for scope in function_scopes(ast) {
        let reader = DigestReader::new(&scope, Some(&helpers));
        let mut comparisons = Comparisons {
            reader: &reader,
            found: Vec::new(),
        };
        comparisons.visit_block(scope.body);
        for (line, operator, kind) in comparisons.found {
            findings.push(timing_finding(file, line, operator, kind));
        }
    }
}

/// Find the digest each top-level free function returns, so a call to it counts as computing that digest.
///
/// `ast` is the parsed file; only functions declared at its top level are read, and their own calls to helpers are not.
/// Returns one digest per function name. A keyed result takes precedence over a plain hash when a helper can return either.
/// A name the file declares again, in an inline module or a function body, is left out: a bare call beside that
/// declaration runs it, not the top-level helper.
fn helper_digests(ast: &syn::File) -> BTreeMap<String, Digest> {
    let mut helpers = BTreeMap::new();
    for item in &ast.items {
        let syn::Item::Fn(function) = item else {
            continue;
        };
        let scope = FnScope {
            body: &function.block,
            parameters: parameter_names(&function.sig),
        };
        let reader = DigestReader::new(&scope, None);
        let preferred_digest = returned_values(&function.block)
            .into_iter()
            .filter_map(|value| reader.digest(value, MAX_NAME_HOPS))
            .max_by_key(|digest| digest.kind);
        if let Some(digest) = preferred_digest {
            helpers.insert(function.sig.ident.to_string(), digest);
        }
    }
    let repeated = repeated_item_names(ast);
    helpers.retain(|name, _| !repeated.contains(name));
    helpers
}

/// List the values a function body returns: its tail expression and each `return` outside closures and nested items.
///
/// `body` is the function body.
/// Returns the returned expressions, empty for a body that ends in a statement and never returns a value.
fn returned_values(body: &syn::Block) -> Vec<&syn::Expr> {
    let mut returns = Returns { values: Vec::new() };
    returns.visit_block(body);
    if let Some(syn::Stmt::Expr(tail, None)) = body.stmts.last() {
        returns.values.push(tail);
    }
    returns.values
}

/// Gathers `return` values without entering closures or nested items, whose returns are not the function's.
struct Returns<'a> {
    values: Vec<&'a syn::Expr>,
}

impl<'ast> Visit<'ast> for Returns<'ast> {
    /// Leaves nested items to their own scopes.
    ///
    /// `_item` is the nested item, which is not read.
    /// Returns unit.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Leaves closures out, because their `return` ends the closure.
    ///
    /// `_closure` is the closure, which is not read.
    /// Returns unit.
    fn visit_expr_closure(&mut self, _closure: &'ast syn::ExprClosure) {}

    /// Records the value of a `return`.
    ///
    /// `node` is the return expression; a bare `return` records nothing.
    /// Returns unit.
    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if let Some(value) = &node.expr {
            self.values.push(value);
        }
        syn::visit::visit_expr_return(self, node);
    }
}

/// Resolves digest evidence for comparisons in one function body.
///
/// Local reads use the value visible at the comparison or its initializer.
/// The optional helper index lets a comparison use evidence from a top-level function in the same file.
struct DigestReader<'a> {
    values: ScopeValues<'a>,
    helpers: Option<&'a BTreeMap<String, Digest>>,
}

impl<'a> DigestReader<'a> {
    /// Prepare to read one scope's digests.
    ///
    /// `scope` is the function body with its parameter names, and `helpers` maps same-file helper functions to the
    /// digest they return, or is `None` while those helpers are being read themselves.
    /// Returns the reader with the scope's assignments and password-derived output buffers collected.
    fn new(scope: &'a FnScope<'a>, helpers: Option<&'a BTreeMap<String, Digest>>) -> Self {
        Self {
            values: ScopeValues::of(scope),
            helpers,
        }
    }

    /// Say which digest an expression carries.
    ///
    /// `expr` is one side of a comparison or a value it came from, and `hops` limits how many names are followed.
    /// Returns the digest, or `None` when the expression carries no digest computed in this scope.
    fn digest(&self, expr: &syn::Expr, hops: usize) -> Option<Digest> {
        match expr {
            syn::Expr::Paren(inner) => self.digest(&inner.expr, hops),
            syn::Expr::Group(inner) => self.digest(&inner.expr, hops),
            syn::Expr::Reference(inner) => self.digest(&inner.expr, hops),
            syn::Expr::Try(inner) => self.digest(&inner.expr, hops),
            syn::Expr::Unary(inner) if matches!(inner.op, syn::UnOp::Deref(_)) => {
                self.digest(&inner.expr, hops)
            }
            syn::Expr::Index(inner) => self.digest(&inner.expr, hops).map(recoded),
            syn::Expr::MethodCall(call) => self.method_digest(call, hops),
            syn::Expr::Call(call) => self.call_digest(call, hops),
            syn::Expr::Macro(node) if macro_name(&node.mac) == "format" => {
                self.format_digest(&node.mac, hops)
            }
            syn::Expr::Path(_) => self.name_digest(expr, hops),
            _ => None,
        }
    }

    /// Say which digest a method call's result carries.
    ///
    /// `call` is the method call and `hops` limits how many names are followed.
    /// Returns the output of a MAC or hasher object, the same digest after a pass-through or recoding method, the
    /// encoded first argument of an encoder method, or `None`.
    fn method_digest(&self, call: &syn::ExprMethodCall, hops: usize) -> Option<Digest> {
        let method = call.method.to_string();
        let method = method.as_str();
        if FINISHING_METHODS.contains(&method) {
            let kind = self.object(&call.receiver, hops)?;
            // The hmac crate's `finalize` returns `CtOutput`, whose `==` runs in constant time.
            let constant_time = kind == DigestKind::Mac && method.starts_with("finalize");
            return Some(Digest {
                kind,
                constant_time,
            });
        }
        if PASS_THROUGH_METHODS.contains(&method) {
            return self.digest(&call.receiver, hops);
        }
        if RECODING_METHODS.contains(&method) {
            return self.digest(&call.receiver, hops).map(recoded);
        }
        if ENCODING_NAMES.contains(&method) {
            return call
                .args
                .first()
                .and_then(|argument| self.digest(argument, hops))
                .map(recoded);
        }
        None
    }

    /// Say which digest a function call's result carries.
    ///
    /// `call` is the call and `hops` limits how many names are followed.
    /// Returns the digest of a hashing, MAC or password-derivation function, of a same-file helper, the same digest
    /// through `Ok`, `Some`, an encoder or a string conversion, or `None`.
    fn call_digest(&self, call: &syn::ExprCall, hops: usize) -> Option<Digest> {
        let idents = call_path_idents(call);
        let last = idents.last()?.as_str();
        let first_argument = || {
            call.args
                .first()
                .and_then(|argument| self.digest(argument, hops))
        };
        if idents.len() == 1 && matches!(last, "Ok" | "Some") {
            return first_argument();
        }
        if ENCODING_NAMES.contains(&last) || is_conversion_call(&idents) {
            return first_argument().map(recoded);
        }
        if let Some(kind) = digest_call_kind(&idents) {
            return Some(Digest {
                kind,
                constant_time: false,
            });
        }
        if idents.len() == 1 {
            return self.helpers?.get(last).copied();
        }
        None
    }

    /// Say which digest a `format!` call spells out, such as `format!("{:x}", digest)`.
    ///
    /// `mac` is the `format!` invocation and `hops` limits how many names are followed.
    /// Returns a digest from its arguments as text, preferring keyed evidence, or `None` when no argument carries one.
    fn format_digest(&self, mac: &syn::Macro, hops: usize) -> Option<Digest> {
        macro_arguments(mac)
            .iter()
            .skip(1)
            .filter_map(|argument| self.digest(argument, hops))
            .max_by_key(|digest| digest.kind)
            .map(recoded)
    }

    /// Say which digest a local name holds.
    ///
    /// `expr` is a path expression and `hops` limits how many more names are followed.
    /// Returns the digest of a password-derived buffer or the value visible at that use.
    fn name_digest(&self, expr: &syn::Expr, hops: usize) -> Option<Digest> {
        match self.values.at(expr)? {
            LocalValue::DerivedKey => Some(Digest {
                kind: DigestKind::Mac,
                constant_time: false,
            }),
            LocalValue::Expression(value) if hops > 0 => self.digest(value, hops - 1),
            _ => None,
        }
    }

    /// Say whether an expression is a MAC or hasher object, such as `HmacSha256::new_from_slice(key)?` or `Sha256::new()`.
    ///
    /// `expr` is the receiver of a finishing method and `hops` limits how many names are followed.
    /// Returns the object's digest kind, or `None` when the expression is not a recognised MAC or hasher.
    fn object(&self, expr: &syn::Expr, hops: usize) -> Option<DigestKind> {
        match expr {
            syn::Expr::Paren(inner) => self.object(&inner.expr, hops),
            syn::Expr::Group(inner) => self.object(&inner.expr, hops),
            syn::Expr::Reference(inner) => self.object(&inner.expr, hops),
            syn::Expr::Try(inner) => self.object(&inner.expr, hops),
            syn::Expr::MethodCall(call) => {
                let method = call.method.to_string();
                (PASS_THROUGH_METHODS.contains(&method.as_str())
                    || OBJECT_METHODS.contains(&method.as_str()))
                .then(|| self.object(&call.receiver, hops))
                .flatten()
            }
            syn::Expr::Call(call) => object_call_kind(&call_path_idents(call)),
            syn::Expr::Path(_) if hops > 0 => match self.values.at(expr)? {
                LocalValue::Expression(value) => self.object(value, hops - 1),
                _ => None,
            },
            _ => None,
        }
    }

    /// Recognise a constant operand so the rule can focus on comparisons between runtime values.
    ///
    /// `expr` is one side of a comparison and `hops` limits how many names are followed.
    /// Returns true for supported literal and constant shapes, including a local whose visible value is constant.
    fn is_constant(&self, expr: &syn::Expr, hops: usize) -> bool {
        match expr {
            syn::Expr::Lit(_) => true,
            syn::Expr::Paren(inner) => self.is_constant(&inner.expr, hops),
            syn::Expr::Group(inner) => self.is_constant(&inner.expr, hops),
            syn::Expr::Reference(inner) => self.is_constant(&inner.expr, hops),
            syn::Expr::Array(array) => array
                .elems
                .iter()
                .all(|element| self.is_constant(element, hops)),
            syn::Expr::Repeat(repeat) => self.is_constant(&repeat.expr, hops),
            syn::Expr::MethodCall(call) => {
                RECODING_METHODS.contains(&call.method.to_string().as_str())
                    && self.is_constant(&call.receiver, hops)
            }
            syn::Expr::Path(path) => self.path_is_constant(path, hops),
            _ => false,
        }
    }

    /// Say whether a path names a constant.
    ///
    /// `path` is a path expression and `hops` limits how many names are followed.
    /// Returns true for a local with a known constant value, or a constant-like path with no local binding.
    fn path_is_constant(&self, path: &syn::ExprPath, hops: usize) -> bool {
        let Some(last) = path.path.segments.last() else {
            return false;
        };
        let name = last.ident.to_string();
        match self.values.at(path) {
            Some(LocalValue::Expression(value)) if hops > 0 => self.is_constant(value, hops - 1),
            Some(_) => false,
            None => name == "None" || is_constant_name(&name),
        }
    }

    /// Say whether a comparison between `left` and `right` reveals a secret digest through its timing.
    ///
    /// `left` and `right` are the two sides of an `==` or `!=`.
    /// Returns the digest kind to report, or `None` when no side carries a digest outside a constant-time output type,
    /// a side is constant, or a plain hash sits beside no secret name.
    fn reportable(&self, left: &syn::Expr, right: &syn::Expr) -> Option<DigestKind> {
        let digests: Vec<Digest> = [left, right]
            .into_iter()
            .filter_map(|side| self.digest(side, MAX_NAME_HOPS))
            .collect();
        if digests.iter().any(|digest| digest.constant_time) {
            return None;
        }
        let kind = digests.iter().map(|digest| digest.kind).max()?;
        if self.is_constant(left, MAX_NAME_HOPS) || self.is_constant(right, MAX_NAME_HOPS) {
            return None;
        }
        (kind == DigestKind::Mac || names_secret(left) || names_secret(right)).then_some(kind)
    }
}

/// Finds the `==` and `!=` comparisons in one scope that reveal a digest.
struct Comparisons<'r, 'a> {
    reader: &'r DigestReader<'a>,
    found: Vec<(usize, &'static str, DigestKind)>,
}

impl<'ast> Visit<'ast> for Comparisons<'_, '_> {
    /// Leaves nested items to their own scopes.
    ///
    /// `_item` is the nested item, which is not read.
    /// Returns unit.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Records an `==` or `!=` whose sides reveal a digest, then reads both sides for further comparisons.
    ///
    /// `binary` is the binary expression.
    /// Returns unit.
    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        let operator = match binary.op {
            syn::BinOp::Eq(_) => Some("=="),
            syn::BinOp::Ne(_) => Some("!="),
            _ => None,
        };
        if let Some(operator) = operator {
            if let Some(kind) = self.reader.reportable(&binary.left, &binary.right) {
                self.found.push((node_line(binary), operator, kind));
            }
        }
        syn::visit::visit_expr_binary(self, binary);
    }
}

/// Say which digest a function call computes directly, from its path.
///
/// `idents` are the call path's names, such as `["Sha256", "digest"]` or `["ring", "hmac", "sign"]`.
/// Returns `Mac` for a MAC signing call or a call whose name starts with `pbkdf2`, `Hash` for a one-shot hash, and
/// `None` otherwise.
fn digest_call_kind(idents: &[String]) -> Option<DigestKind> {
    let last = idents.last()?.as_str();
    let previous = idents
        .len()
        .checked_sub(2)
        .map(|index| idents[index].as_str());
    if last.starts_with("pbkdf2")
        || (idents.iter().any(|ident| is_mac_name(ident)) && matches!(last, "sign" | "mac"))
    {
        return Some(DigestKind::Mac);
    }
    let one_shot = matches!(last, "digest" | "compute" | "hash")
        && (idents.iter().any(|ident| is_hash_name(ident))
            || matches!(previous, Some("digest" | "hash")));
    let named = is_hash_name(last) && previous == Some("sha");
    (one_shot || named).then_some(DigestKind::Hash)
}

/// Say which object a constructor call builds, such as a MAC from `Hmac::<Sha256>::new_from_slice` or a hasher from `Sha256::new`.
///
/// `idents` are the call path's names.
/// Returns `Mac` when a name is a MAC type or module, `Hash` when one is a hash type or `digest` module, else `None`.
fn object_call_kind(idents: &[String]) -> Option<DigestKind> {
    if idents.iter().any(|ident| is_mac_name(ident)) {
        Some(DigestKind::Mac)
    } else if idents
        .iter()
        .any(|ident| is_hash_name(ident) || ident == "digest")
    {
        Some(DigestKind::Hash)
    } else {
        None
    }
}

/// Say whether a call converts its argument to a string or vector, such as `String::from_utf8(bytes)`.
///
/// `idents` are the call path's names.
/// Returns true for `String::from`, `String::from_utf8`, `String::from_utf8_lossy` and `Vec::from`.
fn is_conversion_call(idents: &[String]) -> bool {
    let names: Vec<&str> = idents.iter().map(String::as_str).collect();
    matches!(
        names.as_slice(),
        ["String", "from" | "from_utf8" | "from_utf8_lossy"] | ["Vec", "from"]
    )
}

/// Say whether a name is a MAC type or module, such as `Hmac`, `HmacSha256`, `Cmac`, `Blake2bMac` or `hmac`.
///
/// `ident` is one path segment.
/// Returns true when it starts with `hmac` or ends with `mac`, ignoring case.
fn is_mac_name(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    lower.starts_with("hmac") || lower.ends_with("mac")
}

/// Say whether a name is a hash type or module, such as `Sha256`, `sha2`, `Md5`, `Sha3_512` or `Blake2b512`.
///
/// `ident` is one path segment.
/// Returns true for `sha` or `md` followed by a digit, and for the other hash families' prefixes, ignoring case.
fn is_hash_name(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    let digit_after = |prefix: &str| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(|character: char| character.is_ascii_digit()))
    };
    digit_after("sha")
        || digit_after("md")
        || HASH_PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

/// Say whether a name follows Rust's constant naming, such as `EXPECTED_DIGEST`.
///
/// `name` is the last segment of a path.
/// Returns true when it has an upper-case letter and no lower-case one.
fn is_constant_name(name: &str) -> bool {
    name.chars().any(|character| character.is_ascii_uppercase())
        && !name.chars().any(|character| character.is_ascii_lowercase())
}

/// Say whether a name in a comparison side, split into words, carries a secret word.
///
/// `expr` is one side of a comparison; identifiers inside a macro such as `format!` count, string literal text does not.
/// Returns true when some identifier word is in `SECRET_WORDS`.
fn names_secret(expr: &syn::Expr) -> bool {
    let mut names = SecretNames { found: false };
    names.visit_expr(expr);
    names.found
}

/// Looks for a secret word among the identifiers of one expression.
struct SecretNames {
    found: bool,
}

impl<'ast> Visit<'ast> for SecretNames {
    /// Notes an identifier that contains a secret word.
    ///
    /// `ident` is any identifier in the expression.
    /// Returns unit.
    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        self.found |= is_secret_name(&ident.to_string());
    }

    /// Notes a secret word among a macro's identifier tokens, which the syntax tree leaves unparsed.
    ///
    /// `mac` is the macro invocation.
    /// Returns unit.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.found |= tokens_name_secret(mac.tokens.clone());
        syn::visit::visit_macro(self, mac);
    }
}

/// Say whether an identifier, split into words, carries a secret word.
///
/// `name` is one identifier.
/// Returns true when one of its words is in `SECRET_WORDS`.
fn is_secret_name(name: &str) -> bool {
    name_words(name)
        .iter()
        .any(|word| SECRET_WORDS.contains(&word.as_str()))
}

/// Say whether a macro body's identifier tokens carry a secret word.
///
/// `tokens` is the macro body.
/// Returns true when an identifier token, nested groups included, is a secret name.
fn tokens_name_secret(tokens: proc_macro2::TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        proc_macro2::TokenTree::Ident(ident) => is_secret_name(&ident.to_string()),
        proc_macro2::TokenTree::Group(group) => tokens_name_secret(group.stream()),
        _ => false,
    })
}

/// Build the finding for one digest compared without constant time.
///
/// `file` supplies the displayed path, `line` is the comparison's first line, `operator` is `==` or `!=`, and `kind`
/// says whether the digest is a MAC or a hash.
/// Returns the `security.timing-safe-comparison` finding with the operator and digest kind in its metadata.
fn timing_finding(file: &SourceFile, line: usize, operator: &str, kind: DigestKind) -> Finding {
    let (label, display) = match kind {
        DigestKind::Mac => ("hmac", "MAC"),
        DigestKind::Hash => ("hash", "hash"),
    };
    Finding::new(FindingDescriptor {
        rule_id: "security.timing-safe-comparison".to_string(),
        message: format!(
            "Computed {display} compared with `{operator}` instead of a constant-time comparison."
        ),
        file_path: file.display_path.clone(),
        line: Some(line),
        severity: Severity::Warning,
        pillar: Pillar::Security,
        confidence: Confidence::Medium,
        symbol: None,
        remediation: Some(REMEDIATION.to_string()),
        metadata: json!({ "comparison": operator, "digest": label }),
    })
}
