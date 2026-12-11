//! Find the caller-chosen values that reach a standard-library process builder, one function body at a time.
//!
//! A parameter, `self` included, holds a value its caller chose. The value stays caller-chosen through a `let` alias, a
//! destructuring pattern, a field or index read, a borrowing or copying conversion such as `as_str` or `clone`, an array,
//! a `vec!` or `format!` argument, and a `push` or `extend` onto a local collection. Any other call returns a value this
//! module treats as fixed, as gruff-py's taint rules treat unknown calls. A numeric or `bool` parameter cannot carry an
//! option or shell text, so it never counts. `as_str` keeps a choice only from a parameter declared as text or a local
//! holding a choice; a field's `as_str` counts as fixed, because an enum or newtype field's `as_str` renders one of the
//! type's own names.

use std::collections::BTreeSet;
use syn::spanned::Spanned;
use syn::visit::Visit;

use super::security_scopes::{
    call_path_idents, macro_arguments, macro_name, node_line, parameter_names, single_ident,
    FnScope, LocalValue, ScopeValues,
};

/// Method calls that return the receiver's own value, borrowed, copied or converted, so a caller's choice survives them.
const CONVERSIONS: &[&str] = &[
    "as_deref",
    "as_os_str",
    "as_path",
    "as_ref",
    "as_slice",
    "borrow",
    "clone",
    "cloned",
    "copied",
    "expect",
    "into",
    "into_iter",
    "iter",
    "skip",
    "take",
    "to_os_string",
    "to_owned",
    "to_path_buf",
    "to_string",
    "to_vec",
    "unwrap",
];

/// Method calls that add their arguments to a local collection, such as an argument vector built before the command.
const COLLECTION_WRITES: &[&str] = &["append", "extend", "insert", "push", "push_str"];

/// How many local bindings a value is followed through before it counts as fixed.
const HOPS: usize = 6;

/// The process constructors and argument calls of every function body in one file, with each body's local values.
pub(super) struct ProcessCommandSources<'a> {
    scopes: Vec<SourceScope<'a>>,
}

/// Program signals from every constructor starting on one source line.
#[derive(Default)]
pub(super) struct ProgramEvidence {
    pub(super) shell_interpreter: bool,
    pub(super) dynamic_executable: bool,
}

/// Executable evidence resolved from one constructor argument.
enum ProgramKind {
    Fixed,
    Shell,
    Dynamic,
}

/// One function body: the lines it spans, what its locals hold, and the process calls written in it.
struct SourceScope<'a> {
    first_line: usize,
    last_line: usize,
    values: ScopeValues<'a>,
    parameters: BTreeSet<String>,
    fixed_parameters: BTreeSet<String>,
    text_parameters: BTreeSet<String>,
    calls: ProcessCalls<'a>,
}

/// The process-related calls written directly in one function body, closures included and nested functions left out.
#[derive(Default)]
struct ProcessCalls<'a> {
    constructors: Vec<&'a syn::ExprCall>,
    arguments: Vec<&'a syn::ExprMethodCall>,
    collection_writes: Vec<&'a syn::ExprMethodCall>,
}

impl<'a> ProcessCommandSources<'a> {
    /// Read every function, method and trait default body in `ast`.
    ///
    /// Returns one entry per body; a file without function bodies gives none.
    pub(super) fn from_ast(ast: &'a syn::File) -> Self {
        let mut collector = SignatureCollector { scopes: Vec::new() };
        collector.visit_file(ast);
        Self {
            scopes: collector.scopes,
        }
    }

    /// Collect the program signals for `Command::new` calls on `line`.
    ///
    /// `line` is the 1-based line a constructor call starts on.
    /// Returns `None` when the syntax tree shows no constructor there, as inside a macro call.
    pub(super) fn program_evidence(&self, line: usize) -> Option<ProgramEvidence> {
        let scope = self.scope_at(line)?;
        let programs = scope
            .calls
            .constructors
            .iter()
            .filter(|call| node_line(*call) == line)
            .filter_map(|call| call.args.first());
        let mut evidence = None;
        for program in programs {
            let evidence = evidence.get_or_insert_with(ProgramEvidence::default);
            match scope.program_kind(program, HOPS) {
                ProgramKind::Shell => evidence.shell_interpreter = true,
                ProgramKind::Dynamic => evidence.dynamic_executable = true,
                ProgramKind::Fixed => {}
            }
        }
        evidence
    }

    /// Say whether an `.arg` or `.args` call between `first_line` and `last_line` passes a caller-chosen value.
    ///
    /// Lines are 1-based and inclusive, and a call counts by the line of its method name.
    /// Returns true when some such call's argument holds a caller's choice, and false otherwise or outside any function.
    pub(super) fn has_caller_chosen_argument(&self, first_line: usize, last_line: usize) -> bool {
        let Some(scope) = self.scope_at(first_line) else {
            return false;
        };
        scope.calls.arguments.iter().any(|call| {
            let line = call.method.span().start().line;
            (first_line..=last_line).contains(&line)
                && call
                    .args
                    .iter()
                    .any(|argument| scope.is_caller_chosen(argument, HOPS))
        })
    }

    /// Pick the innermost function body that contains `line`, a 1-based line.
    ///
    /// Returns the containing body with the fewest lines, or `None` when no function body contains `line`.
    fn scope_at(&self, line: usize) -> Option<&SourceScope<'a>> {
        self.scopes
            .iter()
            .filter(|scope| (scope.first_line..=scope.last_line).contains(&line))
            .min_by_key(|scope| scope.last_line - scope.first_line)
    }
}

impl<'a> SourceScope<'a> {
    /// Say whether `expr` holds a value this function's caller chose.
    ///
    /// `hops` bounds how many local bindings are followed; at zero a local counts as fixed.
    /// Returns true for a parameter that is not numeric or `bool`, and for a value derived from one in the ways the module
    /// documentation lists, or for the process's own command-line arguments; false otherwise.
    fn is_caller_chosen(&self, expr: &syn::Expr, hops: usize) -> bool {
        match expr {
            syn::Expr::Reference(reference) => self.is_caller_chosen(&reference.expr, hops),
            syn::Expr::Paren(paren) => self.is_caller_chosen(&paren.expr, hops),
            syn::Expr::Group(group) => self.is_caller_chosen(&group.expr, hops),
            syn::Expr::Try(attempt) => self.is_caller_chosen(&attempt.expr, hops),
            syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
                self.is_caller_chosen(&unary.expr, hops)
            }
            syn::Expr::Field(field) => self.is_caller_chosen(&field.base, hops),
            syn::Expr::Index(index) => self.is_caller_chosen(&index.expr, hops),
            syn::Expr::Array(array) => array
                .elems
                .iter()
                .any(|element| self.is_caller_chosen(element, hops)),
            syn::Expr::Tuple(tuple) => tuple
                .elems
                .iter()
                .any(|element| self.is_caller_chosen(element, hops)),
            syn::Expr::MethodCall(call) if call.method == "as_str" => {
                self.is_caller_chosen_text(&call.receiver, hops)
            }
            syn::Expr::MethodCall(call) => {
                CONVERSIONS.contains(&call.method.to_string().as_str())
                    && self.is_caller_chosen(&call.receiver, hops)
            }
            syn::Expr::Call(call) => reads_process_arguments(call),
            syn::Expr::Macro(mac) => self.macro_reads_caller_choice(&mac.mac, hops),
            syn::Expr::Path(_) => self.local_is_caller_chosen(expr, hops),
            _ => false,
        }
    }

    /// Say whether `receiver`, the value an `as_str` call reads, is caller-chosen text.
    ///
    /// `hops` bounds how many local bindings are followed.
    /// Returns true for a parameter declared as text, such as `&str`, `String`, `OsStr`, `Path`, `impl AsRef<...>` or a
    /// generic type, or a local holding a caller's choice; false for a field, a parameter of another type, or anything else.
    fn is_caller_chosen_text(&self, receiver: &syn::Expr, hops: usize) -> bool {
        match receiver {
            syn::Expr::Paren(paren) => self.is_caller_chosen_text(&paren.expr, hops),
            syn::Expr::Path(_) => match single_ident(receiver) {
                Some(name) if self.values.reaching_write(receiver) == Some((0, 0)) => {
                    self.text_parameters.contains(&name)
                }
                Some(_) => self.local_is_caller_chosen(receiver, hops),
                None => false,
            },
            _ => false,
        }
    }

    /// Say whether the one-name path `expr` reads a parameter, a local holding a caller's choice, or a local collection a
    /// caller's choice was added to before this read.
    ///
    /// `hops` bounds how many local bindings are followed; at zero a local counts as fixed.
    /// Returns true for a parameter that is not numeric or `bool` and for such a local, and false for a longer path or
    /// anything else.
    fn local_is_caller_chosen(&self, expr: &syn::Expr, hops: usize) -> bool {
        let Some(name) = single_ident(expr) else {
            return false;
        };
        let write = self.values.reaching_write(expr);
        if write == Some((0, 0)) {
            return !self.fixed_parameters.contains(&name);
        }
        if hops == 0 {
            return false;
        }
        let held = match self.values.at(expr) {
            Some(LocalValue::Expression(value) | LocalValue::Destructured(value)) => {
                self.is_caller_chosen(value, hops - 1)
            }
            Some(LocalValue::DerivedKey | LocalValue::Unknown) | None => false,
        };
        held || (write.is_some()
            && self.collection_received_choice(&name, write, node_line(expr), hops - 1))
    }

    /// Say whether a `push`, `extend` or similar call before `line` added a caller's choice to the local `name` whose
    /// reaching write is `write`.
    ///
    /// `line` is the 1-based line of the read, and `hops` bounds how many local bindings each added value is followed through.
    /// Returns true when such a call on the same binding passes a caller-chosen value, and false otherwise.
    fn collection_received_choice(
        &self,
        name: &str,
        write: Option<(usize, usize)>,
        line: usize,
        hops: usize,
    ) -> bool {
        self.calls.collection_writes.iter().any(|call| {
            single_ident(&call.receiver).as_deref() == Some(name)
                && self.values.reaching_write(&call.receiver) == write
                && call.method.span().start().line < line
                && call
                    .args
                    .iter()
                    .any(|argument| self.is_caller_chosen(argument, hops))
        })
    }

    /// Say whether a `format!` or `vec!` call carries a caller's choice in an argument or a named `format!` capture.
    ///
    /// A capture such as `{path}` counts when it names a parameter that is not numeric or `bool`; a local of the same
    /// name cannot be told apart from the literal's text.
    ///
    /// `mac` is the macro call, and `hops` bounds how many local bindings each argument is followed through.
    /// Returns true when a capture or an argument holds a caller's choice, and false for any other macro.
    fn macro_reads_caller_choice(&self, mac: &syn::Macro, hops: usize) -> bool {
        let name = macro_name(mac);
        if name != "format" && name != "vec" {
            return false;
        }
        let arguments = macro_arguments(mac);
        let captured = name == "format"
            && arguments.first().is_some_and(|template| {
                format_captures(template).iter().any(|capture| {
                    self.parameters.contains(capture) && !self.fixed_parameters.contains(capture)
                })
            });
        captured
            || arguments
                .iter()
                .any(|argument| self.is_caller_chosen(argument, hops))
    }

    /// Resolve whether the program is a shell, another fixed program, or chosen at run time.
    ///
    /// `expr` is the program a `Command::new` call takes, and `hops` bounds how many local bindings are followed; at zero a local counts as chosen at run time.
    /// Returns `Shell` for a resolved shell name, `Fixed` for another fixed program, or `Dynamic` for a runtime value.
    /// Unresolved constants and compile-time `env!` and `concat!` count as fixed.
    fn program_kind(&self, expr: &syn::Expr, hops: usize) -> ProgramKind {
        match expr {
            syn::Expr::Lit(literal) => match &literal.lit {
                syn::Lit::Str(text) if is_shell_program(&text.value()) => ProgramKind::Shell,
                syn::Lit::Str(_) => ProgramKind::Fixed,
                _ => ProgramKind::Dynamic,
            },
            syn::Expr::Reference(reference) => self.program_kind(&reference.expr, hops),
            syn::Expr::Paren(paren) => self.program_kind(&paren.expr, hops),
            syn::Expr::Group(group) => self.program_kind(&group.expr, hops),
            syn::Expr::MethodCall(call)
                if CONVERSIONS.contains(&call.method.to_string().as_str()) =>
            {
                self.program_kind(&call.receiver, hops)
            }
            syn::Expr::Macro(mac) if matches!(macro_name(&mac.mac).as_str(), "concat" | "env") => {
                ProgramKind::Fixed
            }
            syn::Expr::Path(path) => match single_ident(expr) {
                Some(_) => match self.values.at(expr) {
                    Some(LocalValue::Expression(value)) if hops > 0 => {
                        self.program_kind(value, hops - 1)
                    }
                    Some(_) => ProgramKind::Dynamic,
                    None => ProgramKind::Fixed,
                },
                None if path.path.segments.last().is_some_and(|segment| {
                    let name = segment.ident.to_string();
                    name.chars().any(char::is_alphabetic) && !name.chars().any(char::is_lowercase)
                }) =>
                {
                    ProgramKind::Fixed
                }
                None => ProgramKind::Dynamic,
            },
            _ => ProgramKind::Dynamic,
        }
    }
}

/// Say whether `program` names a supported shell, including a path or Windows executable name.
/// Returns true when the executable's basename names a shell this rule recognises.
fn is_shell_program(program: &str) -> bool {
    let name = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    matches!(
        name.strip_suffix(".exe").unwrap_or(&name),
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "cmd" | "powershell" | "pwsh"
    )
}

/// Say whether `call` reads the running process's command-line arguments, as `env::args()` and `env::args_os()` do.
///
/// Returns true when the called path ends in `env::args` or `env::args_os`, and false otherwise.
fn reads_process_arguments(call: &syn::ExprCall) -> bool {
    let idents = call_path_idents(call);
    let tail: Vec<&str> = idents.iter().rev().take(2).map(String::as_str).collect();
    matches!(tail.as_slice(), ["args" | "args_os", "env"])
}

/// Name the identifiers a `format!` template captures inline, such as `path` in `"--file={path}"`.
///
/// `template` is the macro's first argument; anything other than a string literal captures nothing.
/// Returns each name that follows an unescaped `{` and ends at `}` or `:`; positional and empty braces are left out.
fn format_captures(template: &syn::Expr) -> Vec<String> {
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(text),
        ..
    }) = template
    else {
        return Vec::new();
    };
    let value = text.value();
    let mut captures = Vec::new();
    let mut rest = value.as_str();
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(stripped) = rest.strip_prefix('{') {
            rest = stripped;
            continue;
        }
        let name: String = rest
            .chars()
            .take_while(|character| character.is_alphanumeric() || *character == '_')
            .collect();
        let closes = rest[name.len()..].starts_with('}') || rest[name.len()..].starts_with(':');
        if closes
            && name
                .chars()
                .next()
                .is_some_and(|first| !first.is_ascii_digit())
        {
            captures.push(name);
        }
    }
    captures
}

/// Say whether a parameter's type holds text: `str`, `String`, `OsStr`, `OsString`, `Path`, `PathBuf` or `Cow`, an
/// `impl` trait such as `impl AsRef<OsStr>`, or one of the function's own type parameters, looking through a reference.
///
/// `parameter_type` is the declared type and `generics` names the signature's type parameters.
/// Returns true for those types, and false for any other named type, such as an enum or a struct.
fn is_text_type(parameter_type: &syn::Type, generics: &BTreeSet<String>) -> bool {
    match parameter_type {
        syn::Type::Reference(reference) => is_text_type(&reference.elem, generics),
        syn::Type::ImplTrait(_) => true,
        syn::Type::Path(path) if path.qself.is_none() => {
            path.path.segments.last().is_some_and(|segment| {
                let name = segment.ident.to_string();
                generics.contains(&name)
                    || matches!(
                        name.as_str(),
                        "str" | "String" | "OsStr" | "OsString" | "Path" | "PathBuf" | "Cow"
                    )
            })
        }
        _ => false,
    }
}

/// Say whether a parameter's type is a primitive number or `bool`, looking through a reference.
///
/// `parameter_type` is the declared type.
/// Returns true for `bool`, a float, or a signed or unsigned integer, and false for any other type.
fn is_numeric_or_bool(parameter_type: &syn::Type) -> bool {
    match parameter_type {
        syn::Type::Reference(reference) => is_numeric_or_bool(&reference.elem),
        syn::Type::Path(path) if path.qself.is_none() => {
            path.path.get_ident().is_some_and(|ident| {
                matches!(
                    ident.to_string().as_str(),
                    "bool"
                        | "f32"
                        | "f64"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                        | "u8"
                        | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                )
            })
        }
        _ => false,
    }
}

/// Walks a file and records each function body with its signature's parameters and its process calls.
struct SignatureCollector<'a> {
    scopes: Vec<SourceScope<'a>>,
}

impl<'a> SignatureCollector<'a> {
    /// Record one body: its line span, local values, parameter names and the process calls written in it.
    ///
    /// `signature` declares the parameters and `body` is the block that follows it.
    /// Returns unit.
    fn record(&mut self, signature: &'a syn::Signature, body: &'a syn::Block) {
        let parameters = parameter_names(signature);
        let fixed_parameters = signature
            .inputs
            .iter()
            .filter_map(|input| match input {
                syn::FnArg::Typed(typed) if is_numeric_or_bool(&typed.ty) => {
                    single_ident_pattern(&typed.pat)
                }
                _ => None,
            })
            .collect();
        let generics: BTreeSet<String> = signature
            .generics
            .type_params()
            .map(|parameter| parameter.ident.to_string())
            .collect();
        let text_parameters = signature
            .inputs
            .iter()
            .filter_map(|input| match input {
                syn::FnArg::Typed(typed) if is_text_type(&typed.ty, &generics) => {
                    single_ident_pattern(&typed.pat)
                }
                _ => None,
            })
            .collect();
        let scope = FnScope {
            body,
            parameters: parameters.clone(),
        };
        let mut calls = ProcessCalls::default();
        calls.visit_block(body);
        self.scopes.push(SourceScope {
            first_line: body.span().start().line,
            last_line: body.span().end().line,
            values: ScopeValues::of(&scope),
            parameters,
            fixed_parameters,
            text_parameters,
            calls,
        });
    }
}

/// Name the identifier a parameter pattern binds when it is one plain name.
///
/// Returns the name, or `None` for a destructuring or wildcard pattern.
fn single_ident_pattern(pattern: &syn::Pat) -> Option<String> {
    match pattern {
        syn::Pat::Ident(binding) => Some(binding.ident.to_string()),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for SignatureCollector<'ast> {
    /// Records a free function, then keeps walking it for nested functions.
    ///
    /// `item` is the function. Returns unit.
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.record(&item.sig, &item.block);
        syn::visit::visit_item_fn(self, item);
    }

    /// Records a method, then keeps walking it for nested functions.
    ///
    /// `item` is the method. Returns unit.
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.record(&item.sig, &item.block);
        syn::visit::visit_impl_item_fn(self, item);
    }

    /// Records a trait method's default body when it has one, then keeps walking it for nested functions.
    ///
    /// `item` is the trait method. Returns unit.
    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(body) = &item.default {
            self.record(&item.sig, body);
        }
        syn::visit::visit_trait_item_fn(self, item);
    }
}

impl<'ast> Visit<'ast> for ProcessCalls<'ast> {
    /// Returns unit without entering a nested item, which is its own scope.
    fn visit_item(&mut self, _item: &'ast syn::Item) {}

    /// Records a `Command::new(...)` call, then reads its arguments.
    ///
    /// Returns unit.
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let idents = call_path_idents(call);
        if idents.ends_with(&["Command".to_string(), "new".to_string()]) {
            self.constructors.push(call);
        }
        syn::visit::visit_expr_call(self, call);
    }

    /// Records `.arg` and `.args` calls and collection writes, then reads the receiver and arguments.
    ///
    /// `call` is the method call. Returns unit.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if method == "arg" || method == "args" {
            self.arguments.push(call);
        } else if COLLECTION_WRITES.contains(&method.as_str()) {
            self.collection_writes.push(call);
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}
