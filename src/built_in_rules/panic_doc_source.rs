//! Exclude unused local functions and closures from the enclosing function's panic documentation check.
//! A reference can be enough to keep a body in scope, for example when a function is passed as a callback.
//! A same-file macro can call a local function by name. Follow visible definitions and imports without expanding the macro.

use super::*;
use std::borrow::Cow;

/// Use the parsed file `ast` to exclude unused local functions and closures from the enclosing function's panic contract.
/// Look up names in `references`, which includes constant initializers.
/// Returns a copy of `runtime` with unused declarations blanked at their original byte offsets, or the original text if nothing changed.
pub(crate) fn panic_doc_source<'a>(
    runtime: &'a str,
    references: &str,
    ast: &syn::File,
) -> Cow<'a, str> {
    // A crate path can reach an export before its definition appears in the file.
    let mut exports = MacroExports {
        references,
        definitions: Vec::new(),
    };
    if references.contains("macro_export") {
        exports.visit_file(ast);
    }
    let mut source = PanicDocSource {
        code: Cow::Borrowed(runtime),
        references,
        exports: exports.definitions,
        imports: Vec::new(),
        root_exports_visible: true,
        module_depth: 0,
        macros: Vec::new(),
        macro_calls: Vec::new(),
        has_local_functions: false,
    };
    source.import_macros(&ast.items);
    source.visit_file(ast);
    source.code
}

/// Collect exported macros before checking calls because a crate path can refer to a later definition.
/// Each entry keeps the name and the masked body so strings and comments cannot make a local function look used.
struct MacroExports<'a> {
    references: &'a str,
    definitions: Vec<(String, &'a str)>,
}

impl<'ast> Visit<'ast> for MacroExports<'_> {
    /// Collect the masked body of an exported macro in `item`. Returns unit.
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item
            .attrs
            .iter()
            .any(|attr| attr.path().is_ident("macro_export"))
        {
            if let Some(definition) = macro_definition(item, self.references) {
                self.definitions.push(definition);
            }
        }
    }
}

/// Returns the name and masked body of a macro_rules definition in `item`, if its span maps to `references`.
fn macro_definition<'a>(item: &syn::ItemMacro, references: &'a str) -> Option<(String, &'a str)> {
    if !item.mac.path.is_ident("macro_rules") {
        return None;
    }
    let range = item.mac.delimiter.span().join().byte_range();
    Some((item.ident.as_ref()?.to_string(), references.get(range)?))
}

/// Keep a separate view for rustdoc because line checks still inspect unwraps inside unused closures.
/// Blanking declarations in `code` preserves the parser's byte offsets. Name lookups in `references` still see constant initializers.
/// Only modules with `#[macro_use]` extend textual scope on exit. Crate exports remain available separately.
struct PanicDocSource<'a, 'b> {
    code: Cow<'a, str>,
    references: &'b str,
    exports: Vec<(String, &'b str)>,
    imports: Vec<(String, &'b str)>,
    root_exports_visible: bool,
    module_depth: usize,
    macros: Vec<(String, &'b str)>,
    // Each call keeps its source offset and the bodies reachable through the definitions visible there.
    macro_calls: Vec<(usize, &'b str)>,
    has_local_functions: bool,
}

impl PanicDocSource<'_, '_> {
    /// Bind macro imports in `items` before visiting calls, including calls above the `use` declaration. Returns unit.
    fn import_macros<'a>(&mut self, items: impl IntoIterator<Item = &'a Item>) {
        if self.exports.is_empty() {
            return;
        }
        for item in items {
            if let Item::Use(import) = item {
                self.import_tree(&import.tree, self.module_depth);
            }
        }
    }

    /// Follow crate-root globs, named imports and aliases in `tree` from `depth` modules below the crate root. Returns unit.
    /// In `use crate::invoke as run`, look up the body of `invoke` but match calls to `run!`.
    fn import_tree(&mut self, tree: &syn::UseTree, depth: usize) {
        use syn::UseTree;
        let (name, binding) = match tree {
            UseTree::Path(path) if path.ident == "crate" => return self.import_tree(&path.tree, 0),
            UseTree::Path(path) if path.ident == "super" && depth > 0 => {
                return self.import_tree(&path.tree, depth - 1);
            }
            UseTree::Group(group) => {
                for member in &group.items {
                    self.import_tree(member, depth);
                }
                return;
            }
            UseTree::Glob(_) if depth == 0 => {
                // Globs have lower priority than explicit imports, regardless of declaration order.
                self.root_exports_visible = true;
                return;
            }
            UseTree::Name(item) if depth == 0 => (&item.ident, &item.ident),
            UseTree::Rename(item) if depth == 0 => (&item.ident, &item.rename),
            _ => return,
        };
        if let Some((_, body)) = self.exports.iter().find(|(export, _)| name == export) {
            self.imports.push((binding.to_string(), body));
        }
    }
}

impl<'ast> Visit<'ast> for PanicDocSource<'_, '_> {
    /// Remember a `macro_rules!` definition in `item` so a later invocation can refer to a local function. Returns unit.
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if let Some(definition) = macro_definition(item, self.references) {
            self.macros.push(definition);
        } else {
            self.visit_macro(&item.mac);
        }
    }

    /// Resolve `call` before a later macro definition can shadow the one that runs here. Returns unit.
    fn visit_macro(&mut self, call: &'ast syn::Macro) {
        if !self.has_local_functions || (self.macros.is_empty() && self.exports.is_empty()) {
            return;
        }
        let range = call.span().byte_range();
        let Some(code) = self.references.get(range.clone()) else {
            return;
        };
        // A bare call first sees the latest local definition, then imports. Root exports are visible directly or through a glob.
        // A qualified call bypasses local shadowing, so the same name can reach a different body.
        let bare_root_exports = if self.root_exports_visible {
            self.exports.as_slice()
        } else {
            &[]
        };
        let mut pending = vec![code];
        // A wrapper can call another macro or itself. Follow each name once per lookup path to stop cycles.
        let mut visited = BTreeSet::new();
        while let Some(caller) = pending.pop() {
            let bare = self
                .macros
                .iter()
                .rev()
                .chain(self.imports.iter().rev())
                .chain(bare_root_exports)
                .map(|def| (def, false));
            let qualified = self.exports.iter().map(|def| (def, true));
            for ((name, body), crate_path) in bare.chain(qualified) {
                if invokes_macro(caller, name, crate_path, self.module_depth)
                    && visited.insert((name, crate_path))
                {
                    self.macro_calls.push((range.start, body));
                    pending.push(body);
                }
            }
        }
    }

    /// Retain macros from `module` for following items only when it carries `macro_use`. Returns unit.
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let inherited = self.macros.len();
        // A child module inherits visible macro_rules! definitions, but needs its own imports.
        let outer_imports = std::mem::take(&mut self.imports);
        let outer_exports = std::mem::take(&mut self.root_exports_visible);
        self.module_depth += 1;
        if let Some((_, items)) = &module.content {
            self.import_macros(items);
        }
        syn::visit::visit_item_mod(self, module);
        self.module_depth -= 1;
        self.imports = outer_imports;
        self.root_exports_visible = outer_exports;
        if !module
            .attrs
            .iter()
            .any(|attr| attr.path().is_ident("macro_use"))
        {
            self.macros.truncate(inherited);
        }
    }

    /// Visit `block` in source order before deciding which declarations to blank. A call can precede its local function. Returns unit.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let inherited = self.macros.len();
        let inherited_imports = self.imports.len();
        let inherited_exports = self.root_exports_visible;
        self.import_macros(block.stmts.iter().filter_map(|stmt| match stmt {
            syn::Stmt::Item(item) => Some(item),
            _ => None,
        }));
        let first_call = self.macro_calls.len();
        let outer_functions = self.has_local_functions;
        self.has_local_functions |= block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, syn::Stmt::Item(Item::Fn(_))));
        syn::visit::visit_block(self, block);
        self.imports.truncate(inherited_imports);
        self.root_exports_visible = inherited_exports;
        self.macros.truncate(inherited);
        let calls = &self.macro_calls[first_call..];
        for (index, statement) in block.stmts.iter().enumerate() {
            if unused_local_callable(index, block, self.references, calls) {
                let range = statement.span().byte_range();
                if let Some(body) = self.code.get(range.clone()) {
                    let blank = " ".repeat(body.len());
                    self.code.to_mut().replace_range(range, &blank);
                }
            }
        }
        // A nested block may call a function declared in its parent. Release the calls once no enclosing function needs them.
        self.has_local_functions = outer_functions;
        if !outer_functions {
            self.macro_calls.clear();
        }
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

/// Returns whether the end of `path` names the crate root from `module_depth` inline modules below it.
/// A wrapper may use `$crate`. A relative path needs one `super` per enclosing module.
fn names_crate_root(path: &str, module_depth: usize) -> bool {
    let mut path = path.trim_end();
    let mut parents = 0;
    while let Some(before) = path.strip_suffix("super") {
        if !is_word_boundary_match(path.as_bytes(), before.len(), "super".len()) {
            return false;
        }
        parents += 1;
        let Some(prefix) = before.trim_end().strip_suffix("::") else {
            return parents == module_depth;
        };
        path = prefix.trim_end();
    }
    let ends_with = |word: &str| {
        path.strip_suffix(word)
            .is_some_and(|before| is_word_boundary_match(path.as_bytes(), before.len(), word.len()))
    };
    (parents == 0 && ends_with("crate")) || (parents == module_depth && ends_with("self"))
}

/// Returns whether masked `code` invokes `macro_name` at `module_depth`.
/// With `crate_path` require a path to the crate root, otherwise a bare name.
fn invokes_macro(code: &str, macro_name: &str, crate_path: bool, module_depth: usize) -> bool {
    code.match_indices(macro_name).any(|(start, _)| {
        let prefix = code[..start].trim_end().strip_suffix("::");
        if crate_path != prefix.is_some()
            || prefix.is_some_and(|path| !names_crate_root(path, module_depth))
        {
            return false;
        }
        let suffix = code[start + macro_name.len()..].trim_start();
        is_word_boundary_match(code.as_bytes(), start, macro_name.len())
            && suffix
                .strip_prefix('!')
                .is_some_and(|args| args.trim_start().starts_with(['(', '[', '{']))
    })
}

/// Returns the binding pattern for a closure assigned to `local`, stripping its optional type annotation. Other initializers return None.
fn closure_binding(local: &syn::Local) -> Option<&syn::Pat> {
    if !matches!(local.init.as_ref()?.expr.as_ref(), syn::Expr::Closure(_)) {
        return None;
    }
    Some(match &local.pat {
        syn::Pat::Type(typed) => typed.pat.as_ref(),
        pattern => pattern,
    })
}

/// Returns true if the statement at `index` declares a local function or closure with no other reference in `block`.
/// Search `references` with comments and strings masked. Even passing the name to another function can run the code.
/// The bodies reached by `macro_calls` can name functions at the invocation site. Any arm counts because the check does not expand macros.
fn unused_local_callable(
    index: usize,
    block: &syn::Block,
    references: &str,
    macro_calls: &[(usize, &str)],
) -> bool {
    let statement = &block.stmts[index];
    let ident = match statement {
        syn::Stmt::Item(Item::Fn(function)) => &function.sig.ident,
        syn::Stmt::Local(local) => match closure_binding(local) {
            // A closure assigned to `_` is discarded immediately, so its body cannot run through this binding.
            Some(syn::Pat::Wild(_)) => return true,
            Some(syn::Pat::Ident(binding)) if binding.subpat.is_none() => &binding.ident,
            _ => return false,
        },
        _ => return false,
    };
    let name = ident.to_string();
    let name = name.strip_prefix("r#").unwrap_or(&name);
    let is_function = matches!(statement, syn::Stmt::Item(Item::Fn(_)));
    if is_function {
        let declaration = statement.span().byte_range();
        if macro_calls
            .iter()
            .any(|(offset, body)| !declaration.contains(offset) && references_callable(body, name))
        {
            return false;
        }
    }
    // Functions resolve at the macro call site. A reference in a shadowed definition alone cannot run the function.
    block.stmts.iter().enumerate().all(|(other, stmt)| {
        let definition = matches!(stmt, syn::Stmt::Item(Item::Macro(item)) if item.mac.path.is_ident("macro_rules"));
        if other == index || (is_function && definition) {
            return true;
        }
        references.get(stmt.span().byte_range()).is_some_and(|code| !references_callable(code, name))
    })
}
