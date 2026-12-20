//! Exclude unused local functions and closures from the enclosing function's panic documentation check.
//! A reference can be enough to keep a body in scope, for example when a function is passed as a callback.
//! The check follows references through same-file macros without expanding them.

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
    let mut source = PanicDocSource {
        code: Cow::Borrowed(runtime),
        references,
        macros: Vec::new(),
        macro_calls: Vec::new(),
        has_local_functions: false,
    };
    source.visit_file(ast);
    source.code
}

/// Keep a separate view for rustdoc because line checks still inspect unwraps inside unused closures.
/// Blanking declarations in `code` preserves the parser's byte offsets. Name lookups in `references` still see constant initializers.
/// Blocks and modules inherit visible macros. Only modules with `#[macro_use]` export their definitions on exit.
struct PanicDocSource<'a, 'b> {
    code: Cow<'a, str>,
    references: &'b str,
    macros: Vec<(String, &'b str)>,
    // Each call keeps its source offset and the bodies reachable through the definitions visible there.
    macro_calls: Vec<(usize, &'b str)>,
    has_local_functions: bool,
}

impl<'ast> Visit<'ast> for PanicDocSource<'_, '_> {
    /// Remember a `macro_rules!` definition in `item` so a later invocation can refer to a local function. Returns unit.
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if !item.mac.path.is_ident("macro_rules") {
            self.visit_macro(&item.mac);
            return;
        }
        let range = item.mac.delimiter.span().join().byte_range();
        if let (Some(name), Some(body)) = (&item.ident, self.references.get(range)) {
            self.macros.push((name.to_string(), body));
        }
    }

    /// Resolve `call` before a later macro definition can shadow the one that runs here. Returns unit.
    fn visit_macro(&mut self, call: &'ast syn::Macro) {
        if !self.has_local_functions || self.macros.is_empty() {
            return;
        }
        let range = call.span().byte_range();
        let Some(code) = self.references.get(range.clone()) else {
            return;
        };
        // Follow wrappers in the caller's scope. The newest definition wins and visiting each name once stops recursion.
        let mut pending = vec![code];
        let mut visited = BTreeSet::new();
        while let Some(caller) = pending.pop() {
            for (name, body) in self.macros.iter().rev() {
                if invokes_macro(caller, name) && visited.insert(name) {
                    self.macro_calls.push((range.start, body));
                    pending.push(body);
                }
            }
        }
    }

    /// Retain macros from `module` for following items only when it carries `macro_use`. Returns unit.
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let inherited = self.macros.len();
        syn::visit::visit_item_mod(self, module);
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
        let first_call = self.macro_calls.len();
        let outer_functions = self.has_local_functions;
        self.has_local_functions |= block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, syn::Stmt::Item(Item::Fn(_))));
        syn::visit::visit_block(self, block);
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

/// Returns whether masked `code` invokes the macro named `macro_name` with any Rust delimiter.
fn invokes_macro(code: &str, macro_name: &str) -> bool {
    code.match_indices(macro_name).any(|(start, _)| {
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
