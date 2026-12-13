//! Shared syntax helpers for the security rules that read one function body at a time.
//!
//! Each function, method or trait default body is its own scope. A function nested inside it is a separate scope, while
//! closures stay part of the body that defines them, so a value a closure computes is read with its function.

use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned;
use syn::visit::Visit;

/// One function body a scope-reading security rule inspects, with the names its parameters bind.
pub(super) struct FnScope<'a> {
    pub(super) body: &'a syn::Block,
    pub(super) parameters: BTreeSet<String>,
}

/// Collect every function, method and trait default body in `ast`, nested functions included, in source order.
///
/// `ast` is the parsed file.
/// Returns one scope per body; a file without function bodies returns an empty list.
pub(super) fn function_scopes(ast: &syn::File) -> Vec<FnScope<'_>> {
    let mut collector = ScopeCollector { scopes: Vec::new() };
    collector.visit_file(ast);
    collector.scopes
}

/// Walks a whole file and records each function body it meets.
struct ScopeCollector<'a> {
    scopes: Vec<FnScope<'a>>,
}

impl<'ast> Visit<'ast> for ScopeCollector<'ast> {
    /// Records a free function's body, then keeps walking it for nested functions.
    ///
    /// `item` is the function item.
    /// Returns unit.
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.scopes.push(FnScope {
            body: &item.block,
            parameters: parameter_names(&item.sig),
        });
        syn::visit::visit_item_fn(self, item);
    }

    /// Records a method's body, then keeps walking it for nested functions.
    ///
    /// `item` is the method inside an `impl` block.
    /// Returns unit.
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.scopes.push(FnScope {
            body: &item.block,
            parameters: parameter_names(&item.sig),
        });
        syn::visit::visit_impl_item_fn(self, item);
    }

    /// Records a trait method's default body when it has one, then keeps walking it for nested functions.
    ///
    /// `item` is the trait method; one without a default body adds no scope.
    /// Returns unit.
    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(body) = &item.default {
            self.scopes.push(FnScope {
                body,
                parameters: parameter_names(&item.sig),
            });
        }
        syn::visit::visit_trait_item_fn(self, item);
    }
}

/// Name every free function, `const` and `static` that `ast` declares more than once, at any depth.
///
/// An inline module or a function body can declare a top-level item's name again, and a bare name beside that
/// declaration reads it instead. A rule that resolves bare names against top-level items leaves these names unresolved.
/// Associated functions and constants are read through their type and are not counted, and neither is a constant
/// declared in a block.
/// Returns the repeated names; a file whose item names are all distinct returns an empty set.
pub(super) fn repeated_item_names(ast: &syn::File) -> BTreeSet<String> {
    /// Sorts each declared name into seen once or seen again.
    #[derive(Default)]
    struct Declared {
        seen: BTreeSet<String>,
        repeated: BTreeSet<String>,
    }
    impl Declared {
        /// Records one declaration of `ident`.
        /// Returns unit.
        fn add(&mut self, ident: &syn::Ident) {
            let name = ident.to_string();
            if !self.seen.insert(name.clone()) {
                self.repeated.insert(name);
            }
        }
    }
    impl<'ast> Visit<'ast> for Declared {
        /// Records the free function `item`, then walks its body for nested items.
        /// Returns unit.
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            self.add(&item.sig.ident);
            syn::visit::visit_item_fn(self, item);
        }

        /// Records the constant `item`.
        /// Returns unit.
        fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
            self.add(&item.ident);
            syn::visit::visit_item_const(self, item);
        }

        /// Records the static `item`.
        /// Returns unit.
        fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
            self.add(&item.ident);
            syn::visit::visit_item_static(self, item);
        }

        /// Skips a constant declared in a block, which `ScopeValues` already binds as a local of that block.
        /// Returns unit after walking any other `statement`.
        fn visit_stmt(&mut self, statement: &'ast syn::Stmt) {
            if !matches!(statement, syn::Stmt::Item(syn::Item::Const(_))) {
                syn::visit::visit_stmt(self, statement);
            }
        }
    }
    let mut declared = Declared::default();
    declared.visit_file(ast);
    declared.repeated
}

/// Name the bindings a signature's parameters introduce.
///
/// `signature` is the function signature; `self` counts as a parameter named `self`.
/// Returns `self` and all parameter bindings, including names inside destructuring patterns.
pub(super) fn parameter_names(signature: &syn::Signature) -> BTreeSet<String> {
    signature
        .inputs
        .iter()
        .flat_map(|input| match input {
            syn::FnArg::Receiver(_) => BTreeSet::from(["self".to_string()]),
            syn::FnArg::Typed(typed) => pattern_names(&typed.pat),
        })
        .collect()
}

/// Name the single identifier a pattern binds, looking through a type ascription.
///
/// `pattern` is a `let` or parameter pattern.
/// Returns the identifier, or `None` for tuple, struct, wildcard and other destructuring patterns.
pub(super) fn pattern_ident(pattern: &syn::Pat) -> Option<String> {
    match pattern {
        syn::Pat::Ident(binding) if binding.subpat.is_none() => Some(binding.ident.to_string()),
        syn::Pat::Type(typed) => pattern_ident(&typed.pat),
        _ => None,
    }
}

/// Evidence for a local at one use site.
///
/// `Destructured` names the value a pattern took apart, such as `custom` for `if let Some(args) = custom`, a `match`
/// scrutinee or a `for` loop's iterator; the bound name holds part of that value, not the value itself.
/// `Unknown` keeps a local visible to the rule when its value cannot be recovered from the syntax.
/// An absent lookup leaves room for the caller to look up a file-level constant instead.
#[derive(Clone, Copy)]
pub(super) enum LocalValue<'a> {
    Expression(&'a syn::Expr),
    Destructured(&'a syn::Expr),
    DerivedKey,
    Unknown,
}

/// Records the reaching write alongside the value so consumers can distinguish reused names.
#[derive(Clone, Copy)]
struct Binding<'a> {
    declaration_frame: usize,
    write: Option<(usize, usize)>,
    value: LocalValue<'a>,
}

/// Reaching values at single-name expressions, keyed by their source position.
///
/// A read keeps the evidence visible at that point, even if a later statement rebinds the name.
/// The rule can use that evidence to distinguish a verified token from a different token with the same name.
pub(super) struct ScopeValues<'a> {
    uses: BTreeMap<(usize, usize), Binding<'a>>,
}

impl<'a> ScopeValues<'a> {
    /// Return an index of the `scope`'s visible locals, starting with its parameters.
    pub(super) fn of(scope: &FnScope<'a>) -> Self {
        Self::with_mutating_methods(scope, &[])
    }

    /// Return the local values in `scope`, treating calls to `mutating_methods` as writes to their receivers.
    /// Each rule supplies its own list because syntax alone doesn't tell us how a method borrows `self`.
    pub(super) fn with_mutating_methods(scope: &FnScope<'a>, mutating_methods: &'a [&str]) -> Self {
        let mut collector = ValueCollector {
            uses: BTreeMap::new(),
            frames: vec![BTreeMap::new()],
            mutating_methods,
        };
        for name in &scope.parameters {
            // The caller supplies parameter values. Use a synthetic write position to identify the incoming binding.
            collector.bind(name.clone(), (0, 0), LocalValue::Unknown);
        }
        collector.visit_block(scope.body);
        Self {
            uses: collector.uses,
        }
    }

    /// Return the local value at `expr`. An unbound name may resolve to a file-level constant.
    pub(super) fn at(&self, expr: &impl Spanned) -> Option<LocalValue<'a>> {
        self.uses
            .get(&position(expr.span()))
            .map(|binding| binding.value)
    }

    /// Return the write position for an unambiguous local read at `expr`, including the synthetic position for parameters.
    /// Returns `None` when no binding was recorded or a nested write made its origin uncertain.
    pub(super) fn reaching_write(&self, expr: &syn::Expr) -> Option<(usize, usize)> {
        self.uses.get(&position(expr.span()))?.write
    }
}

/// Return the line and column of the first token in `span`.
fn position(span: proc_macro2::Span) -> (usize, usize) {
    let start = span.start();
    (start.line, start.column)
}

/// Tracks local writes by lexical block, and records the visible value at each read.
struct ValueCollector<'a> {
    uses: BTreeMap<(usize, usize), Binding<'a>>,
    frames: Vec<BTreeMap<String, Binding<'a>>>,
    mutating_methods: &'a [&'a str],
}

impl<'a> ValueCollector<'a> {
    /// Introduce `name` with its current `value` and the source location of the write.
    /// Returns unit after inserting the binding in the active frame.
    fn bind(&mut self, name: String, write: (usize, usize), value: LocalValue<'a>) {
        let declaration_frame = self.frames.len() - 1;
        self.frames[declaration_frame].insert(
            name,
            Binding {
                declaration_frame,
                write: Some(write),
                value,
            },
        );
    }

    /// Record a write to `name`, keeping the known value inside its block.
    /// Returns unit after invalidating assumptions about the binding in enclosing blocks.
    fn assign(&mut self, name: String, write: (usize, usize), value: LocalValue<'a>) {
        let Some(visible_binding) = self
            .frames
            .iter()
            .rev()
            .find_map(|frame| frame.get(&name))
            .copied()
        else {
            return;
        };
        let current_frame = self.frames.len() - 1;
        // An enclosing path may skip or defer this write. Only the declaring frame and its overlays can lose the earlier value.
        for binding in self.frames[visible_binding.declaration_frame..current_frame]
            .iter_mut()
            .filter_map(|frame| frame.get_mut(&name))
        {
            binding.write = None;
            binding.value = LocalValue::Unknown;
        }
        self.frames[current_frame].insert(
            name,
            Binding {
                declaration_frame: visible_binding.declaration_frame,
                write: Some(write),
                value,
            },
        );
    }

    /// Remember the visible binding of `ident` for a later rule lookup by source position.
    /// Returns unit and leaves an unbound name out of the index.
    fn record_read(&mut self, ident: &proc_macro2::Ident) {
        let name = ident.to_string();
        if let Some(binding) = self.frames.iter().rev().find_map(|frame| frame.get(&name)) {
            self.uses.insert(position(ident.span()), *binding);
        }
    }

    /// Bind every name in `pattern`, assigning a value only when the entire pattern is one name.
    /// The names of a destructuring pattern record the expression it took apart, or `Unknown` without one.
    /// Returns unit after recording the names in the active frame.
    fn bind_pattern(&mut self, pattern: &syn::Pat, value: LocalValue<'a>) {
        if let Some(name) = pattern_ident(pattern) {
            self.bind(name, position(pattern.span()), value);
            return;
        }
        let part = match value {
            LocalValue::Expression(source) | LocalValue::Destructured(source) => {
                LocalValue::Destructured(source)
            }
            LocalValue::DerivedKey | LocalValue::Unknown => LocalValue::Unknown,
        };
        for name in pattern_names(pattern) {
            self.bind(name, position(pattern.span()), part);
        }
    }

    /// Return the local name that `call` mutates, looking through parentheses and explicit mutable borrows.
    /// Other methods and receivers such as fields have no matching local write.
    fn mutated_receiver(&self, call: &syn::ExprMethodCall) -> Option<String> {
        let method = &call.method;
        if !self.mutating_methods.iter().any(|&name| method == name) {
            return None;
        }
        let mut receiver = call.receiver.as_ref();
        loop {
            receiver = match receiver {
                syn::Expr::Paren(inner) => &inner.expr,
                syn::Expr::Group(inner) => &inner.expr,
                syn::Expr::Reference(inner) if inner.mutability.is_some() => &inner.expr,
                _ => return single_ident(receiver),
            };
        }
    }

    /// Record the effect on a local lent mutably by `expr`. A recognised KDF sets `derived`.
    /// Returns unit and skips arguments that do not lend a plain name mutably.
    fn record_mutation(&mut self, expr: &syn::Expr, derived: bool) {
        if let syn::Expr::Reference(reference) = expr {
            if let Some(name) = reference
                .mutability
                .and_then(|_| single_ident(&reference.expr))
            {
                let value = if derived {
                    LocalValue::DerivedKey
                } else {
                    LocalValue::Unknown
                };
                self.assign(name, position(reference.span()), value);
            }
        }
    }

    /// Record identifiers in macro `tokens` for rules that parse those arguments separately.
    /// Returns unit after visiting nested token groups.
    fn record_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(ident) => self.record_read(&ident),
                proc_macro2::TokenTree::Group(group) => self.record_tokens(group.stream()),
                _ => {}
            }
        }
    }

    /// Read a condition `expression` and bind its let-chain names in order.
    /// Returns unit with those names visible to the successful branch.
    fn visit_condition(&mut self, expression: &'a syn::Expr) {
        match expression {
            syn::Expr::Let(binding) => {
                self.visit_expr(&binding.expr);
                self.bind_pattern(&binding.pat, LocalValue::Destructured(&binding.expr));
            }
            syn::Expr::Binary(binary) if matches!(binary.op, syn::BinOp::And(_)) => {
                self.visit_condition(&binary.left);
                self.visit_condition(&binary.right);
            }
            _ => self.visit_expr(expression),
        }
    }
}

impl<'ast> Visit<'ast> for ValueCollector<'ast> {
    /// Returns unit without traversing a nested item, which has its own bindings.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Collect block-local bindings and discard them when leaving the block.
    /// Returns unit with read evidence retained for the `block`.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        self.frames.push(BTreeMap::new());
        // Block constants are visible throughout the block.
        for statement in &block.stmts {
            if let syn::Stmt::Item(syn::Item::Const(item)) = statement {
                self.bind(
                    item.ident.to_string(),
                    position(item.ident.span()),
                    LocalValue::Expression(&item.expr),
                );
            }
        }
        syn::visit::visit_block(self, block);
        self.frames.pop();
    }

    /// Read the initializer of `local` before introducing its new bindings.
    /// Returns unit after recording those bindings.
    fn visit_local(&mut self, local: &'ast syn::Local) {
        syn::visit::visit_local(self, local);
        let value = local.init.as_ref().map_or(LocalValue::Unknown, |init| {
            LocalValue::Expression(&init.expr)
        });
        self.bind_pattern(&local.pat, value);
    }

    /// Read both sides of `assign` before recording its write.
    /// Returns unit with the new value visible to later reads.
    fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
        syn::visit::visit_expr_assign(self, assign);
        if let Some(name) = single_ident(&assign.left) {
            self.assign(
                name,
                position(assign.span()),
                LocalValue::Expression(&assign.right),
            );
        }
    }

    /// A closure's parameters shadow any captured names.
    /// Returns unit after reading the `closure` body with those parameters in scope.
    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.frames.push(BTreeMap::new());
        for pattern in &closure.inputs {
            self.bind_pattern(pattern, LocalValue::Unknown);
        }
        self.visit_expr(&closure.body);
        self.frames.pop();
    }

    /// Read the scrutinee, then keep the names each arm binds from it local to that arm's guard and body.
    /// Returns unit after reading every arm of `matched` in its own frame.
    fn visit_expr_match(&mut self, matched: &'ast syn::ExprMatch) {
        self.visit_expr(&matched.expr);
        for arm in &matched.arms {
            self.frames.push(BTreeMap::new());
            self.bind_pattern(&arm.pat, LocalValue::Destructured(&matched.expr));
            syn::visit::visit_arm(self, arm);
            self.frames.pop();
        }
    }

    /// Read the iterator before binding the loop variable for the loop body.
    /// Returns unit after visiting the `for_loop` body.
    fn visit_expr_for_loop(&mut self, for_loop: &'ast syn::ExprForLoop) {
        self.visit_expr(&for_loop.expr);
        self.frames.push(BTreeMap::new());
        self.bind_pattern(&for_loop.pat, LocalValue::Destructured(&for_loop.expr));
        self.visit_block(&for_loop.body);
        self.frames.pop();
    }

    /// Condition bindings shadow names only on the successful branch.
    /// Returns unit after visiting both paths of the `branch`.
    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        self.frames.push(BTreeMap::new());
        self.visit_condition(&branch.cond);
        // Both arms start after the condition. Only the then arm sees its pattern bindings.
        let incoming = branch
            .else_branch
            .as_ref()
            .map(|_| self.frames[..self.frames.len() - 1].to_vec());
        self.visit_block(&branch.then_branch);
        self.frames.pop();
        if let (Some(incoming), Some((_, alternative))) = (incoming, &branch.else_branch) {
            let then_frames = std::mem::replace(&mut self.frames, incoming);
            self.visit_expr(alternative);
            // A write reaching only one arm cannot supply a known value after the join.
            for (frame, then_frame) in self.frames.iter_mut().zip(then_frames) {
                for (name, binding) in frame {
                    if then_frame.get(name).and_then(|other| other.write) != binding.write {
                        binding.write = None;
                        binding.value = LocalValue::Unknown;
                    }
                }
            }
        }
    }

    /// Condition bindings are visible in a while loop's body.
    /// Returns unit after reading the condition and body of `loop_expr`.
    fn visit_expr_while(&mut self, loop_expr: &'ast syn::ExprWhile) {
        self.frames.push(BTreeMap::new());
        self.visit_condition(&loop_expr.cond);
        self.visit_block(&loop_expr.body);
        self.frames.pop();
    }

    /// Remember which binding a plain path reads.
    /// Returns unit and leaves qualified expressions outside local lookup.
    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if path.qself.is_none()
            && path.path.leading_colon.is_none()
            && path.path.segments.len() == 1
        {
            if let Some(segment) = path.path.segments.first() {
                self.record_read(&segment.ident);
            }
        }
    }

    /// Record mutable outputs after reading a function call's inputs.
    /// Returns unit after updating locals passed mutably to `call`.
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        syn::visit::visit_expr_call(self, call);
        for arg in &call.args {
            if matches!(arg, syn::Expr::Reference(reference) if reference.mutability.is_some()) {
                let derives = call_path_idents(call).iter().any(|ident| {
                    let lower = ident.to_ascii_lowercase();
                    lower.contains("pbkdf2") || lower.contains("scrypt")
                });
                self.record_mutation(arg, derives);
            }
        }
    }

    /// Read the inputs of `call` before recording writes to its receiver and explicit mutable arguments.
    /// Returns unit.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        syn::visit::visit_expr_method_call(self, call);
        if let Some(name) = self.mutated_receiver(call) {
            self.assign(name, position(call.method.span()), LocalValue::Unknown);
        }
        for arg in &call.args {
            self.record_mutation(arg, call.method == "hash_password_into");
        }
    }

    /// Record name reads in the arguments that rules parse from `format!` and `vec!`.
    /// Returns unit and skips other `mac` invocations.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if matches!(macro_name(mac).as_str(), "format" | "vec") {
            self.record_tokens(mac.tokens.clone());
        }
    }
}

/// Return all names introduced by `pattern`, including names nested in destructuring.
pub(super) fn pattern_names(pattern: &syn::Pat) -> BTreeSet<String> {
    #[derive(Default)]
    struct Names(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Names {
        /// Returns unit after collecting the identifier and subpattern of `binding`.
        fn visit_pat_ident(&mut self, binding: &'ast syn::PatIdent) {
            self.0.insert(binding.ident.to_string());
            syn::visit::visit_pat_ident(self, binding);
        }
    }
    let mut names = Names::default();
    names.visit_pat(pattern);
    names.0
}

/// Name the one identifier a path expression reads, such as `digest` but not `self.digest` or `crate::DIGEST`.
///
/// `expr` is any expression.
/// Returns the identifier, or `None` for anything other than a one-segment path without generic arguments.
pub(super) fn single_ident(expr: &syn::Expr) -> Option<String> {
    let syn::Expr::Path(path) = expr else {
        return None;
    };
    if path.qself.is_some() || path.path.segments.len() != 1 {
        return None;
    }
    let segment = path.path.segments.first()?;
    segment
        .arguments
        .is_none()
        .then(|| segment.ident.to_string())
}

/// Spell out the segment names of a call target, including the type of a `<Type as Trait>::` prefix.
///
/// `path` is the path expression of a call.
/// Returns the identifiers in order, the qualified type's names first; generic arguments are left out.
pub(super) fn path_idents(path: &syn::ExprPath) -> Vec<String> {
    let mut idents = Vec::new();
    if let Some(qself) = &path.qself {
        if let syn::Type::Path(type_path) = qself.ty.as_ref() {
            idents.extend(
                type_path
                    .path
                    .segments
                    .iter()
                    .map(|segment| segment.ident.to_string()),
            );
        }
    }
    idents.extend(
        path.path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string()),
    );
    idents
}

/// Spell out the segment names of a call's target when it is a path, such as `reqwest::get` or `Hmac::new_from_slice`.
///
/// `call` is the call expression.
/// Returns the identifiers in order, or an empty list when the callee is a closure, field or other expression.
pub(super) fn call_path_idents(call: &syn::ExprCall) -> Vec<String> {
    match call.func.as_ref() {
        syn::Expr::Path(path) => path_idents(path),
        _ => Vec::new(),
    }
}

/// Name the last segment of a macro path, such as `info` for `tracing::info!`.
///
/// `mac` is the macro invocation.
/// Returns the last segment's identifier, or an empty string for an empty path.
pub(super) fn macro_name(mac: &syn::Macro) -> String {
    mac.path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
        .unwrap_or_default()
}

/// Parse a macro's tokens as comma-separated expressions, as `format!` and the logging macros take them.
///
/// `mac` is the macro invocation.
/// Returns the expressions in order, or an empty list when the tokens are not an expression list.
pub(super) fn macro_arguments(mac: &syn::Macro) -> Vec<syn::Expr> {
    use syn::parse::Parser;
    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
        .parse2(mac.tokens.clone())
        .map(|arguments| arguments.into_iter().collect())
        .unwrap_or_default()
}

/// Give the 1-based line a syntax node starts on.
///
/// `node` is any syntax node.
/// Returns its first line.
pub(super) fn node_line(node: &impl Spanned) -> usize {
    node.span().start().line
}

/// Split an identifier into lower-case words at underscores, case changes and digit runs.
///
/// `name` is a Rust identifier such as `expected_signature` or `authToken`.
/// Returns the words, such as `["expected", "signature"]`; an empty name gives no words.
pub(super) fn name_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    for part in name.split('_') {
        let characters: Vec<char> = part.chars().collect();
        let mut word = String::new();
        for (index, &character) in characters.iter().enumerate() {
            if !word.is_empty() && starts_new_word(&characters, index) {
                words.push(std::mem::take(&mut word).to_lowercase());
            }
            word.push(character);
        }
        if !word.is_empty() {
            words.push(word.to_lowercase());
        }
    }
    words
}

/// Say whether the character at `index` begins a new word inside one underscore-free identifier part.
///
/// `characters` is the identifier part and `index` a position after its first character.
/// Returns true at a lower-to-upper change, at the last capital of an acronym followed by lower case, and between
/// letters and digits.
fn starts_new_word(characters: &[char], index: usize) -> bool {
    let previous = characters[index - 1];
    let current = characters[index];
    let next_is_lower = characters
        .get(index + 1)
        .is_some_and(|next| next.is_lowercase());
    (current.is_uppercase() && (previous.is_lowercase() || previous.is_ascii_digit()))
        || (current.is_uppercase() && previous.is_uppercase() && next_is_lower)
        || (current.is_ascii_digit() != previous.is_ascii_digit())
}
