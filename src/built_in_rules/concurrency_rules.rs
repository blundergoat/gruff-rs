//! Concurrency rules inspect parsed Rust function slices without executing code.
//! They report narrow async, channel, and lock-lifetime source shapes while
//! keeping type-dependent conclusions at medium confidence for human review.

use super::*;

/// Standard-library functions that block the thread, in the order in which the rule names them.
const BLOCKING_CALLS: &[&str] = &[
    "std::thread::sleep",
    "std::fs::read_to_string",
    "std::fs::read_dir",
    "std::fs::read_link",
    "std::fs::read",
    "std::fs::write",
    COMMAND_CONSTRUCTOR,
    "std::fs::copy",
    "std::fs::rename",
    "std::fs::remove_file",
    "std::fs::remove_dir",
    "std::fs::remove_dir_all",
    "std::fs::create_dir",
    "std::fs::create_dir_all",
    "std::fs::metadata",
    "std::fs::symlink_metadata",
    "std::fs::exists",
    "std::fs::canonicalize",
    "std::fs::hard_link",
    "std::fs::set_permissions",
    "std::fs::File::open",
    "std::fs::File::create",
    "std::net::TcpStream::connect",
];

/// Creating a command does not block. Running it to its end does.
const COMMAND_CONSTRUCTOR: &str = "std::process::Command::new";

/// How many macro calls deep the blocking-call rule reads, because each one has its whole content parsed again.
const MAX_NESTED_MACROS: usize = 8;

/// Methods of iterators, `Option`, `Result` and `bool` that call the function they are given themselves.
const CALLS_ON_THE_SPOT: &[&str] = &[
    "all",
    "and_then",
    "any",
    "find",
    "find_map",
    "fold",
    "for_each",
    "map_err",
    "map_or",
    "map_or_else",
    "ok_or_else",
    "or_else",
    "then",
    "try_for_each",
    "unwrap_or_else",
];

/// These callbacks can belong to a lazy iterator. Processing the adapter alone does not call them.
const LAZY_CALLBACKS: &[&str] = &["filter", "filter_map", "flat_map", "map"];
const ITERATOR_CONSUMERS: &[&str] = &[
    "all",
    "any",
    "collect",
    "count",
    "find",
    "find_map",
    "fold",
    "for_each",
    "last",
    "next",
    "nth",
    "sum",
    "try_for_each",
];

#[derive(Default, PartialEq)]
enum LocalValue {
    #[default]
    Other,
    Command,
    OptionOrResult,
    /// The first blocking API in an immutable iterator's deferred callbacks.
    IteratorCall(usize),
}

/// Runs the lock rule on one parsed async function. The blocking-call rule reads a whole file at once instead.
///
/// `unit` supplies the file and its full source, `block` is the parsed function, and `searchable_body` is its body text the rule searches.
/// Lock-across-await findings are appended to `findings`; a `block` that is not async adds nothing.
/// Returns unit.
pub(crate) fn analyse_concurrency_block(
    unit: &SourceUnit<'_>,
    block: &FunctionBlock,
    searchable_body: &str,
    findings: &mut Vec<Finding>,
) {
    if block.is_async {
        analyse_lock_across_await(unit, block, searchable_body, findings);
    }
}

/// Reports each async function outside test code that calls one of the `BLOCKING_CALLS` itself, once per function.
///
/// `unit` supplies the file and its syntax tree, and `blocks` are the functions of that file.
/// Each finding is a `concurrency.blocking-call-in-async` warning that is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_async_blocking_calls(
    unit: &SourceUnit<'_>,
    blocks: &[FunctionBlock],
    findings: &mut Vec<Finding>,
) {
    let mut async_blocks = blocks
        .iter()
        .filter(|block| block.is_async && !block.is_test_context())
        .peekable();
    let (Some(ast), true) = (unit.rust_ast, async_blocks.peek().is_some()) else {
        return;
    };
    let mut finder = BlockingCallFinder::default();
    finder.visit_file(ast);
    for block in async_blocks {
        let Some(index) = finder.found.get(&block.body_range.start) else {
            continue;
        };
        let label = BLOCKING_CALLS[*index];
        findings.push(block_finding_with_extras(
            BlockFindingDescriptor {
                rule_id: "concurrency.blocking-call-in-async",
                message: format!(
                    "Async function `{}` calls blocking API `{label}`.",
                    block.name
                ),
                file: unit.file,
                block,
                severity: Severity::Warning,
                pillar: Pillar::Maintainability,
            },
            BlockFindingExtras {
                confidence: Confidence::Medium,
                remediation: Some(
                    "Use an async equivalent or move blocking work behind a dedicated blocking task."
                        .to_string(),
                ),
                metadata: json!({ "pattern": label }),
            },
        ));
    }
}

/// Finds the blocking calls that the async functions of a file make themselves.
///
/// A closure or a nested function does not count, because whoever receives it decides where it runs, as `spawn_blocking` does.
/// Two things inside one do count: an `async` block, because it runs on the executor, and what a method such as `map` calls on the spot.
#[derive(Default)]
struct BlockingCallFinder {
    /// The full path behind each imported name, or `None` when it does not come from the standard library.
    imports: ScopedNames<Option<String>>,
    /// Known commands, eager containers and deferred iterator callbacks in the current scope.
    variables: ScopedNames<LocalValue>,
    /// Where the body of the async function that is being read starts.
    function: Option<usize>,
    /// True inside a closure or a nested function.
    runs_elsewhere: bool,
    /// How many macro calls are around this point.
    macros: usize,
    /// For each async function, by the start of its body, the first of the `BLOCKING_CALLS` that it uses.
    found: BTreeMap<usize, usize>,
    /// The first blocking call in each closure read so far, by where the closure starts and whether its body leaves the executor.
    /// An iterator's callback is read as written and again when the iterator runs, which would double the work at every nested level.
    closures: BTreeMap<(usize, bool), Option<usize>>,
}

impl BlockingCallFinder {
    /// Make the imports of one scope known, so that they hide the same names from the scopes around it.
    ///
    /// `items` are the `use` items of that scope. A name that they import from two places, as behind two `#[cfg(...)]`, stays unknown.
    /// Returns unit.
    fn import<'a>(&mut self, items: impl Iterator<Item = &'a syn::ItemUse>) {
        let mut names = BTreeMap::new();
        for item in items {
            record_imported_names(&item.tree, "", &mut names);
        }
        for (name, path) in names {
            let path = path.filter(|path| path.starts_with("std"));
            self.imports.define(name, path);
        }
    }

    /// Read a function whose `signature` says whether its `body` runs on the executor.
    ///
    /// An async function inside another one counts as part of it.
    /// Returns unit.
    fn read_function(&mut self, signature: &syn::Signature, body: &syn::Block) {
        let is_async = signature.asyncness.is_some();
        let outer_function = self.function;
        let outer_variables = std::mem::take(&mut self.variables);
        let was_elsewhere = std::mem::replace(&mut self.runs_elsewhere, !is_async);
        if is_async && outer_function.is_none() {
            self.function = Some(body.span().byte_range().start);
        }
        self.visit_signature(signature);
        for argument in &signature.inputs {
            if let syn::FnArg::Typed(argument) = argument {
                if option_or_result_type(&argument.ty) {
                    if let Some(name) = binding_name(&argument.pat) {
                        self.variables.define(name, LocalValue::OptionOrResult);
                    }
                }
            }
        }
        self.visit_block(body);
        self.function = outer_function;
        self.variables = outer_variables;
        self.runs_elsewhere = was_elsewhere;
    }

    /// Run `visit`, then drop the variables that it declared, which no longer hide outer names. Returns unit.
    fn in_scope(&mut self, visit: impl FnOnce(&mut Self)) {
        let variables = self.variables.start_scope();
        visit(self);
        self.variables.end_scope(variables);
    }

    /// Read `closure`, whose parameters hold until it ends, and whose body leaves the executor if `runs_elsewhere`.
    ///
    /// The second time, only record what the first one found. Returns unit.
    fn read_closure(&mut self, closure: &syn::ExprClosure, runs_elsewhere: bool) {
        let key = (closure.span().byte_range().start, runs_elsewhere);
        if let Some(known) = self.closures.get(&key).copied() {
            if let (Some(function), Some(index)) = (self.function, known) {
                self.keep_first(function, index);
            }
            return;
        }
        let outer = std::mem::take(&mut self.found);
        let was_elsewhere = std::mem::replace(&mut self.runs_elsewhere, runs_elsewhere);
        self.in_scope(|this| syn::visit::visit_expr_closure(this, closure));
        self.runs_elsewhere = was_elsewhere;
        let inside = std::mem::replace(&mut self.found, outer);
        let first = self
            .function
            .and_then(|function| inside.get(&function).copied());
        self.closures.insert(key, first);
        for (function, index) in inside {
            self.keep_first(function, index);
        }
    }

    /// Remember the blocking call at `index` for `function`, unless an earlier one in the list is known. Returns unit.
    fn keep_first(&mut self, function: usize, index: usize) {
        let first = self.found.entry(function).or_insert(index);
        *first = index.min(*first);
    }

    /// Write `path` in full, so that `fs::read` becomes `std::fs::read` after `use std::fs;`.
    ///
    /// Returns the path as it is written when its first name is not an import of the standard library, or when it names a variable.
    fn full_path(&self, path: &syn::Path) -> String {
        let names: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let written = names.join("::");
        let first = names.first().map_or("", String::as_str);
        // In `fs::read`, the first name is a module or a type even beside a variable called `fs`.
        let is_variable = names.len() == 1 && self.variables.get(first).is_some();
        match self.imports.get(first) {
            Some(Some(import)) if !is_variable && path.leading_colon.is_none() => {
                format!("{import}{}", &written[first.len()..])
            }
            _ => written,
        }
    }

    /// Record the function that `path` names, which the current function calls or hands to a method that calls it. Returns unit.
    fn record_function(&mut self, path: &syn::Path) {
        let name = self.full_path(path);
        if name != COMMAND_CONSTRUCTOR {
            self.record(&name);
        }
    }

    /// Remember `call` for the current async function when it is one of the `BLOCKING_CALLS` and runs on the executor. Returns unit.
    fn record(&mut self, call: &str) {
        let Some(function) = self.function.filter(|_| !self.runs_elsewhere) else {
            return;
        };
        if let Some(index) = BLOCKING_CALLS.iter().position(|known| *known == call) {
            self.keep_first(function, index);
        }
    }

    /// Report whether `expr` is a standard-library command or the process that it started.
    ///
    /// Returns true for a chain of calls that begins with `Command::new(...)` or with a variable that holds such a chain.
    /// A command that `into` turns into the async type of another library does not count.
    fn is_command(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::MethodCall(call) => call.method != "into" && self.is_command(&call.receiver),
            syn::Expr::Try(tried) => self.is_command(&tried.expr),
            syn::Expr::Call(call) => {
                matches!(call.func.as_ref(), syn::Expr::Path(function)
                    if self.full_path(&function.path) == COMMAND_CONSTRUCTOR)
            }
            syn::Expr::Path(variable) => variable.path.get_ident().is_some_and(|name| {
                self.variables.get(&name.to_string()) == Some(&LocalValue::Command)
            }),
            _ => false,
        }
    }
}

impl<'ast> Visit<'ast> for BlockingCallFinder {
    /// Reads `file` with the imports at its top. Returns unit.
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.import(file.items.iter().filter_map(as_import));
        syn::visit::visit_file(self, file);
    }

    /// Reads the inline module `item` with its own imports only, because a module does not see those around it. Returns unit.
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let outer = std::mem::take(&mut self.imports);
        if let Some((_, items)) = &item.content {
            self.import(items.iter().filter_map(as_import));
        }
        syn::visit::visit_item_mod(self, item);
        self.imports = outer;
    }

    /// Reads `block`, whose own imports and variables hold until it ends. Returns unit.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let (imports, variables) = (self.imports.start_scope(), self.variables.start_scope());
        self.import(block.stmts.iter().filter_map(|statement| match statement {
            syn::Stmt::Item(item) => as_import(item),
            _ => None,
        }));
        syn::visit::visit_block(self, block);
        self.imports.end_scope(imports);
        self.variables.end_scope(variables);
    }

    /// Reads the free or nested function `item`. Returns unit.
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.read_function(&item.sig, &item.block);
    }

    /// Reads the method `item`. Returns unit.
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.read_function(&item.sig, &item.block);
    }

    /// Reads `closure`, which runs wherever its receiver calls it unless it is async. Returns unit.
    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.read_closure(closure, closure.asyncness.is_none());
    }

    /// Reads the `async` block `expr`, which runs on the executor wherever it is written. Returns unit.
    fn visit_expr_async(&mut self, expr: &'ast syn::ExprAsync) {
        let was_elsewhere = std::mem::replace(&mut self.runs_elsewhere, false);
        syn::visit::visit_expr_async(self, expr);
        self.runs_elsewhere = was_elsewhere;
    }

    /// Read the initializer of `local` before shadowing its names, retaining deferred calls only for immutable iterators. Returns unit.
    fn visit_local(&mut self, local: &'ast syn::Local) {
        let expr = local.init.as_ref().map(|init| init.expr.as_ref());
        let pattern = match &local.pat {
            syn::Pat::Type(typed) => typed.pat.as_ref(),
            pat => pat,
        };
        let meaning = if expr.is_some_and(|expr| self.is_command(expr)) {
            Some(LocalValue::Command)
        } else if matches!(&local.pat, syn::Pat::Type(typed) if option_or_result_type(&typed.ty))
            || expr.is_some_and(|expr| self.is_eager_container(expr))
        {
            Some(LocalValue::OptionOrResult)
        } else if matches!(pattern, syn::Pat::Ident(name) if name.mutability.is_none()) {
            expr.and_then(|expr| self.deferred_adapter_call(expr))
                .map(LocalValue::IteratorCall)
        } else {
            None
        };
        if let Some(init) = &local.init {
            self.visit_local_init(init);
        }
        self.visit_pat(&local.pat);
        if let (Some(name), Some(meaning)) = (binding_name(&local.pat), meaning) {
            self.variables.define(name, meaning);
        }
    }

    /// Reads the value of the `let` condition `binding` first, because it still sees the names from before. Returns unit.
    fn visit_expr_let(&mut self, binding: &'ast syn::ExprLet) {
        self.visit_expr(&binding.expr);
        self.visit_pat(&binding.pat);
    }

    /// Reads `branch`. The names that its condition declares hold in its first block only. Returns unit.
    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        self.in_scope(|this| {
            this.visit_expr(&branch.cond);
            this.visit_block(&branch.then_branch);
        });
        if let Some((_, otherwise)) = &branch.else_branch {
            self.visit_expr(otherwise);
        }
    }

    /// Reads `repeat`. The names that its condition declares hold until it ends. Returns unit.
    fn visit_expr_while(&mut self, repeat: &'ast syn::ExprWhile) {
        self.in_scope(|this| syn::visit::visit_expr_while(this, repeat));
    }

    /// Reads what `repeat` runs over, then its body, where its variables hold. Returns unit.
    fn visit_expr_for_loop(&mut self, repeat: &'ast syn::ExprForLoop) {
        self.consumed_adapters(&repeat.expr);
        self.visit_expr(&repeat.expr);
        self.in_scope(|this| {
            this.visit_pat(&repeat.pat);
            this.visit_block(&repeat.body);
        });
    }

    /// Reads the match arm `arm`, whose names hold until it ends. Returns unit.
    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.in_scope(|this| syn::visit::visit_arm(this, arm));
    }

    /// Notes the variable that `pattern` declares, which hides an import and an earlier command of its name. Returns unit.
    fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
        syn::visit::visit_pat_ident(self, pattern);
        self.variables
            .define(pattern.ident.to_string(), LocalValue::Other);
    }

    /// Records the function that `call` names, then reads its arguments. Returns unit.
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = call.func.as_ref() {
            self.record_function(&function.path);
        }
        syn::visit::visit_expr_call(self, call);
    }

    /// Records a command that `call` runs to its end, then reads the rest of the chain. Returns unit.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        let waits = matches!(
            method.as_str(),
            "output" | "status" | "wait" | "wait_with_output"
        );
        if waits && self.is_command(&call.receiver) {
            self.record(COMMAND_CONSTRUCTOR);
        }
        if ITERATOR_CONSUMERS.contains(&method.as_str()) {
            self.consumed_adapters(&call.receiver);
        }
        let eager =
            LAZY_CALLBACKS.contains(&method.as_str()) && self.is_eager_container(&call.receiver);
        if !eager && !CALLS_ON_THE_SPOT.contains(&method.as_str()) {
            return syn::visit::visit_expr_method_call(self, call);
        }
        self.visit_expr(&call.receiver);
        self.immediate_arguments(call);
    }

    /// Looks inside `mac` when its arguments are ordinary expressions, as in `println!`. Returns unit.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.function.is_some() && self.macros < MAX_NESTED_MACROS {
            self.macros += 1;
            for argument in macro_arguments(mac) {
                Visit::visit_expr(self, &argument);
            }
            self.macros -= 1;
        }
    }
}

impl BlockingCallFinder {
    /// Returns whether expr names an Option or Result binding or visibly constructs one.
    fn is_eager_container(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Path(path) => path.path.get_ident().is_some_and(|name| {
                self.variables.get(&name.to_string()) == Some(&LocalValue::OptionOrResult)
            }),
            syn::Expr::Call(call) => {
                matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.segments.last().is_some_and(|segment| matches!(segment.ident.to_string().as_str(), "Some" | "Ok" | "Err")))
            }
            syn::Expr::MethodCall(call)
                if call.args.is_empty() && (call.method == "as_ref" || call.method == "as_mut") =>
            {
                self.is_eager_container(&call.receiver)
            }
            _ => false,
        }
    }

    /// Walk the arguments of a call that runs its callbacks immediately. Returns unit.
    fn immediate_arguments(&mut self, call: &syn::ExprMethodCall) {
        for argument in &call.args {
            if !self.read_callback(argument) {
                self.visit_expr(argument);
            }
        }
    }

    /// Read `argument` as a function that runs where it is passed. Returns false for anything but a closure or the name of a function.
    fn read_callback(&mut self, argument: &syn::Expr) -> bool {
        match argument {
            syn::Expr::Closure(closure) => self.read_closure(closure, self.runs_elsewhere),
            syn::Expr::Path(function) => self.record_function(&function.path),
            _ => return false,
        }
        true
    }

    /// Read lazy callbacks only when expr is the receiver of a consumer or the iterable of a for loop. Returns unit.
    fn consumed_adapters(&mut self, mut expr: &syn::Expr) {
        while let syn::Expr::MethodCall(adapter) = expr {
            let method = adapter.method.to_string();
            if LAZY_CALLBACKS.contains(&method.as_str()) {
                // Any other argument is worked out when the adapter is made, so the ordinary visit reads it.
                for argument in &adapter.args {
                    self.read_callback(argument);
                }
            } else if ![
                "enumerate",
                "take",
                "skip",
                "rev",
                "fuse",
                "peekable",
                "copied",
                "cloned",
            ]
            .contains(&method.as_str())
            {
                return;
            }
            expr = &adapter.receiver;
        }
        if let syn::Expr::Path(path) = expr {
            let binding = path
                .path
                .get_ident()
                .and_then(|name| self.variables.get(&name.to_string()));
            if let Some(LocalValue::IteratorCall(index)) = binding {
                self.record(BLOCKING_CALLS[*index]);
            }
        }
    }

    /// Resolve the lazy callbacks in `expr` in their declaration scope without reporting until the iterator is consumed.
    /// Returns the blocking API's index, if the initializer contains one.
    fn deferred_adapter_call(&mut self, expr: &syn::Expr) -> Option<usize> {
        let function = self.function?;
        let saved = std::mem::take(&mut self.found);
        self.consumed_adapters(expr);
        let deferred = self.found.get(&function).copied();
        self.found = saved;
        deferred
    }
}

/// Returns whether the declared kind is explicitly Option or Result, including a reference to one.
fn option_or_result_type(kind: &syn::Type) -> bool {
    match kind {
        syn::Type::Reference(reference) => option_or_result_type(&reference.elem),
        syn::Type::Path(path) => path.path.segments.last().is_some_and(|segment| {
            matches!(segment.ident.to_string().as_str(), "Option" | "Result")
        }),
        _ => false,
    }
}

/// Read `item` as an import. Returns `None` for anything but a `use` item, and for one that only test builds have.
fn as_import(item: &Item) -> Option<&syn::ItemUse> {
    match item {
        Item::Use(import) if !has_cfg_test_attr(&import.attrs) => Some(import),
        _ => None,
    }
}

/// Add every name that one `use` tree imports to `names`, together with its full path.
///
/// `tree` is the part of the item still to read, and `prefix` is the path before it, ending in `::` unless it is empty.
/// A name with two different paths gets `None`.
/// Returns unit.
fn record_imported_names(
    tree: &syn::UseTree,
    prefix: &str,
    names: &mut BTreeMap<String, Option<String>>,
) {
    let (source, local) = match tree {
        syn::UseTree::Path(path) => {
            let prefix = format!("{prefix}{}::", path.ident);
            return record_imported_names(&path.tree, &prefix, names);
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                record_imported_names(item, prefix, names);
            }
            return;
        }
        syn::UseTree::Glob(_) => return,
        syn::UseTree::Name(name) => (&name.ident, &name.ident),
        syn::UseTree::Rename(rename) => (&rename.ident, &rename.rename),
    };
    // `use std::fs::{self}` imports the module named before the braces.
    let path = if source == "self" {
        prefix.trim_end_matches("::").to_string()
    } else {
        format!("{prefix}{source}")
    };
    let name = if local == "self" {
        path.rsplit("::").next().unwrap_or(&path).to_string()
    } else {
        local.to_string()
    };
    names
        .entry(name)
        .and_modify(|known| *known = known.take().filter(|known| *known == path))
        .or_insert(Some(path));
}

/// Reports a guard binding that remains lexically live when a later await begins.
/// Source comments and strings are masked before acquisition evidence is inspected.
///
/// `searchable_body` is the function text scanned line by line, and `unit` also supplies the whole file for struct-field lock evidence.
/// At most one `concurrency.lock-across-await` finding naming `block` is appended to `findings`.
/// Returns unit.
pub(crate) fn analyse_lock_across_await(
    unit: &SourceUnit<'_>,
    block: &FunctionBlock,
    searchable_body: &str,
    findings: &mut Vec<Finding>,
) {
    let code_only_body = strip_rust_comments_after_string_mask(searchable_body);
    let lines: Vec<&str> = code_only_body.lines().collect();
    let sources = LockEvidenceSources {
        function_source: &code_only_body,
        file_source: unit.source,
        masked_file: OnceLock::new(),
    };
    // An absent match means every acquisition was non-lock-shaped, dropped, or scoped out.
    if let Some(guard) = find_lock_guard_held_across_await(&lines, &sources) {
        findings.push(lock_across_await_finding(unit.file, block, &guard));
    }
}

/// Source views that can tie a receiver to a lock type. The function body is checked first;
/// the whole file supplies the declaration for a guard reached through a struct field, which
/// is where async services usually keep shared state.
struct LockEvidenceSources<'a> {
    function_source: &'a str,
    file_source: &'a str,
    masked_file: OnceLock<String>,
}

impl LockEvidenceSources<'_> {
    /// Whether the file mentions a lock type at all. Masking only removes text, so a raw
    /// source without either token cannot produce a masked one that has them; checking here
    /// keeps every lock-free file out of the masking path entirely.
    fn file_has_lock_type(&self) -> bool {
        self.file_source.contains("Mutex") || self.file_source.contains("RwLock")
    }

    /// Mask strings and comments once, and only when a function-scoped lookup came up empty,
    /// so an ordinary async function never pays to scan its whole file.
    ///
    /// Returns the file source with string literals and comments masked, computed on the first call and cached afterwards.
    fn masked_file(&self) -> &str {
        self.masked_file.get_or_init(|| {
            strip_rust_comments_after_string_mask(&strip_rust_string_literals(self.file_source))
        })
    }
}

/// Returns the first qualifying guard because the rule emits one function finding.
/// The full function slice supplies receiver-linked type or constructor evidence.
///
/// `lines` are the comment-stripped function lines checked for `let` guard bindings, and `sources` supplies lock evidence.
/// A binding qualifies when `is_guard_held_across_await` accepts the lines after it; None means no binding qualified.
fn find_lock_guard_held_across_await(
    lines: &[&str],
    sources: &LockEvidenceSources<'_>,
) -> Option<String> {
    let lock_binding = static_regex(
        &LOCK_BINDING_REGEX,
        r"\blet\s+(?:mut\s+)?(?P<guard>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]*);",
    );
    let mut depth = 0usize;
    // Walk bindings in source order so the reported guard is deterministic.
    for (line_index, line) in lines.iter().enumerate() {
        let depth_before_line = depth;
        depth = brace_depth_after_line(depth, line);
        // Ordinary source lines do not begin a candidate guard lifetime.
        let Some(captures) = lock_binding.captures(line) else {
            continue;
        };
        let guard = captures
            .name("guard")
            .expect("lock-binding regex always captures the guard")
            .as_str();
        // A malformed capture cannot describe the assigned acquisition expression.
        let Some(rhs) = captures.name("rhs") else {
            continue;
        };
        // I/O calls, domain methods, and value-extraction chains are not guard bindings.
        if !rhs_is_lock_guard_binding(rhs.as_str(), sources) {
            continue;
        }
        let later_lines = &lines[line_index + 1..];
        // A guard only matters when no drop or scope exit precedes the next await.
        if is_guard_held_across_await(later_lines, guard, depth_before_line, depth) {
            return Some(guard.to_string());
        }
    }
    None
}

/// Classifies a bound RHS as a zero-argument, guard-preserving lock acquisition.
/// Ambiguous read/write methods additionally need evidence tied to their receiver.
///
/// `rhs` is the text after `=` in a `let` binding, and `sources` supplies receiver evidence for `read` and `write` calls.
/// Returns true when a zero-argument `lock`, `read` or `write` call on an identifier has a guard-preserving tail and lock evidence.
fn rhs_is_lock_guard_binding(rhs: &str, sources: &LockEvidenceSources<'_>) -> bool {
    static LOCK_CALL_REGEX: OnceLock<Regex> = OnceLock::new();
    let lock_call = static_regex(
        &LOCK_CALL_REGEX,
        r"\b(?P<receiver>[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(?P<method>lock|read|write)\s*\(\s*\)",
    );
    // A chained RHS may contain more than one named call; accept only a call whose tail
    // preserves the returned guard and whose receiver supplies the required lock signal.
    lock_call.captures_iter(rhs).any(|captures| {
        let found = captures
            .get(0)
            .expect("lock-call regex always captures the complete call");
        let receiver = captures
            .name("receiver")
            .expect("lock-call regex always captures the receiver")
            .as_str();
        let method = captures
            .name("method")
            .expect("lock-call regex always captures the method")
            .as_str();
        let suffix = &rhs[found.end()..];
        // `lock().await` takes an async-aware lock, which exists to be held across an await.
        !suffix.trim_start().starts_with(".await")
            && lock_suffix_is_guard_preserving(suffix)
            && acquisition_has_lock_evidence(method, receiver, sources)
    })
}

/// Keeps `.lock()` as the explicit lock-named heuristic used by mutex APIs.
/// Read/write methods need receiver-linked evidence because I/O uses the same names.
///
/// `method` is the called method, `receiver` the identifier it was called on, and `sources` the text searched for evidence.
/// Returns true for `lock`, or when `receiver` has a `Mutex` or `RwLock` type or constructor in the function text or the masked file.
fn acquisition_has_lock_evidence(
    method: &str,
    receiver: &str,
    sources: &LockEvidenceSources<'_>,
) -> bool {
    // A zero-argument method literally named `lock` is the rule's documented heuristic.
    if method == "lock" {
        return true;
    }
    // A guard bound beside its lock carries its own evidence. A guard taken from `self.state`
    // is declared as a struct field elsewhere in the file, so that declaration is the evidence.
    receiver_has_local_lock_evidence(sources.function_source, receiver)
        || (sources.file_has_lock_type()
            && receiver_has_local_lock_evidence(sources.masked_file(), receiver))
}

/// Finds a receiver type containing `Mutex`/`RwLock` or a local lock constructor.
/// This text check does not resolve type aliases; run over the masked file, it also matches a struct field declared with a lock type.
///
/// `function_source` is the text searched, the function body or the masked whole file, and `receiver` is the identifier to match.
/// Returns true when `receiver` is typed with `Mutex` or `RwLock`, or bound by `let` to a `Mutex::new` or `RwLock::new` call, else false.
fn receiver_has_local_lock_evidence(function_source: &str, receiver: &str) -> bool {
    // Neither receiver-specific pattern can match without a lock type token.
    if !function_source.contains("Mutex") && !function_source.contains("RwLock") {
        return false;
    }

    // Both patterns capture the bound name instead of interpolating the receiver, so each regex compiles once per process.
    // A longer identifier ending in the receiver text captures its own full name, so the equality check rejects it.
    static TYPED_LOCK_RECEIVER_REGEX: OnceLock<Regex> = OnceLock::new();
    static CONSTRUCTED_LOCK_RECEIVER_REGEX: OnceLock<Regex> = OnceLock::new();
    let typed_receiver = static_regex(
        &TYPED_LOCK_RECEIVER_REGEX,
        r"(?s)\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[^=;{}]*\b(?:Mutex|RwLock)\b",
    );
    let constructed_receiver = static_regex(
        &CONSTRUCTED_LOCK_RECEIVER_REGEX,
        r"(?s)\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;{}]+)?=\s*[^;{}]*\b(?:Mutex|RwLock)\s*::\s*new\s*\(",
    );
    let names_receiver = |captures: regex::Captures<'_>| {
        captures
            .get(1)
            .is_some_and(|bound_name| bound_name.as_str() == receiver)
    };
    typed_receiver
        .captures_iter(function_source)
        .any(names_receiver)
        || constructed_receiver
            .captures_iter(function_source)
            .any(names_receiver)
}

/// Checks that the text after a lock call only awaits or unwraps the guard instead of chaining another call on it.
///
/// Returns true when `suffix` is empty or made only of `.await`, `.unwrap()`, `?` and `.expect(` steps, in any order and number.
/// An `.expect(` step ends at its first `)`, so an argument with its own parentheses makes the result false.
fn lock_suffix_is_guard_preserving(mut suffix: &str) -> bool {
    loop {
        suffix = suffix.trim_start();
        if suffix.is_empty() {
            return true;
        }
        if let Some(rest) = suffix.strip_prefix(".await") {
            suffix = rest;
            continue;
        }
        if let Some(rest) = suffix.strip_prefix(".unwrap()") {
            suffix = rest;
            continue;
        }
        if let Some(rest) = strip_expect_suffix(suffix) {
            suffix = rest;
            continue;
        }
        if let Some(rest) = suffix.strip_prefix('?') {
            suffix = rest;
            continue;
        }
        return false;
    }
}

/// Removes one leading `.expect(...)` call from the text that follows a lock acquisition.
///
/// Returns the text after the first `)` past `.expect(`, or None when `suffix` lacks that prefix or a closing parenthesis.
fn strip_expect_suffix(suffix: &str) -> Option<&str> {
    let rest = suffix.strip_prefix(".expect(")?;
    let close = rest.find(')')?;
    Some(&rest[close + 1..])
}

/// Applies a line-based heuristic to decide whether a lock guard is still held when a later line awaits.
///
/// `later_lines` are the function lines after the binding of `guard`, the bound name searched for in a `drop` call.
/// `scope_depth` is the brace depth before the binding line and `depth` the depth after it, updated after each line without an await.
///
/// Returns true at the first line containing `.await` if the depth carried into that line is at least `scope_depth`.
/// Braces on the await line itself are not counted, so a `}` before the await on that line does not end the scope.
///
/// A line holding the exact whitespace-free text of a `drop` call on `guard` gives false first, even on the await line.
/// An earlier line that takes the depth below `scope_depth`, or running out of lines without an await, also gives false.
fn is_guard_held_across_await(
    later_lines: &[&str],
    guard: &str,
    scope_depth: usize,
    mut depth: usize,
) -> bool {
    let drop_call = format!("drop({guard})");
    for line in later_lines {
        if line.contains(&drop_call) {
            return false;
        }
        if line.contains(".await") {
            return depth >= scope_depth;
        }
        depth = brace_depth_after_line(depth, line);
        if depth < scope_depth {
            return false;
        }
    }
    false
}

/// Tracks lexical nesting by counting the braces on one source line.
///
/// `depth` is the nesting before `line`; each `{` adds one and each `}` removes one, never going below zero.
/// Returns the depth after every brace character in `line` is counted.
fn brace_depth_after_line(mut depth: usize, line: &str) -> usize {
    for character in line.chars() {
        match character {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

/// Builds the finding for an async function that holds a lock guard across an await.
///
/// `file` and `block` locate the function, and `guard` is the binding name placed in the message and metadata.
/// Returns a medium-confidence `concurrency.lock-across-await` warning advising to drop the guard or use an async-aware lock.
fn lock_across_await_finding(file: &SourceFile, block: &FunctionBlock, guard: &str) -> Finding {
    block_finding_with_extras(
        BlockFindingDescriptor {
            rule_id: "concurrency.lock-across-await",
            message: format!(
                "Async function `{}` appears to hold lock guard `{guard}` across await.",
                block.name
            ),
            file,
            block,
            severity: Severity::Warning,
            pillar: Pillar::Maintainability,
        },
        BlockFindingExtras {
            confidence: Confidence::Medium,
            remediation: Some(
                "Drop the guard before awaiting or use an async-aware lock.".to_string(),
            ),
            metadata: json!({ "guard": guard }),
        },
    )
}
