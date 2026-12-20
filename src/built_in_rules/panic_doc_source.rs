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
}

impl<'ast> Visit<'ast> for PanicDocSource<'_, '_> {
    /// Remember a `macro_rules!` definition in `item` so a later invocation can refer to a local function. Returns unit.
    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if !item.mac.path.is_ident("macro_rules") {
            return;
        }
        let range = item.mac.delimiter.span().join().byte_range();
        if let (Some(name), Some(body)) = (&item.ident, self.references.get(range)) {
            self.macros.push((name.to_string(), body));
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

    /// Blank unused declarations in `block` and check nested scopes in the remaining statements. Returns unit.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let inherited = self.macros.len();
        for statement in &block.stmts {
            if unused_local_callable(statement, block, self.references, &self.macros) {
                let range = statement.span().byte_range();
                if let Some(body) = self.code.get(range.clone()) {
                    let blank = " ".repeat(body.len());
                    self.code.to_mut().replace_range(range, &blank);
                }
            } else {
                self.visit_stmt(statement);
            }
        }
        self.macros.truncate(inherited);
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

/// Returns true if a macro invoked in `code` can refer to the local function `name`, directly or through other visible `macros`.
/// A reference in any arm counts because the check reads the definition without expanding the invocation.
fn macro_references_function(code: &str, name: &str, macros: &[(String, &str)]) -> bool {
    if macros.is_empty() || !code.contains('!') {
        return false;
    }
    let mut pending = vec![code];
    let mut visited = vec![false; macros.len()];
    while let Some(caller) = pending.pop() {
        for (index, (macro_name, body)) in macros.iter().enumerate() {
            if visited[index] || !invokes_macro(caller, macro_name) {
                continue;
            }
            // A recursive macro can invoke itself. Inspect each visible definition at most once.
            visited[index] = true;
            if references_callable(body, name) {
                return true;
            }
            pending.push(body);
        }
    }
    false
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

/// Returns true if `statement` declares a local function or closure with no other reference in `block`.
/// Search `references` with comments and strings masked. Even passing the name to another function can run the code.
/// A same-file definition in `macros` can name a function at its invocation site.
fn unused_local_callable(
    statement: &syn::Stmt,
    block: &syn::Block,
    references: &str,
    macros: &[(String, &str)],
) -> bool {
    let ident = match statement {
        syn::Stmt::Item(Item::Fn(function)) => &function.sig.ident,
        syn::Stmt::Local(local) => {
            let Some(init) = &local.init else {
                return false;
            };
            if !matches!(init.expr.as_ref(), syn::Expr::Closure(_)) {
                return false;
            }
            let pattern = match &local.pat {
                syn::Pat::Type(typed) => typed.pat.as_ref(),
                pattern => pattern,
            };
            // A closure assigned to `_` is discarded immediately, so its body cannot run through this binding.
            match pattern {
                syn::Pat::Wild(_) => return true,
                syn::Pat::Ident(binding) if binding.subpat.is_none() => &binding.ident,
                _ => return false,
            }
        }
        _ => return false,
    };
    let name = ident.to_string();
    let name = name.strip_prefix("r#").unwrap_or(&name);
    let scope = block.brace_token.span.join().byte_range();
    let declaration = statement.span().byte_range();
    // Rust allows a local function call before its declaration. Keep the warning if either side cannot be checked.
    [scope.start..declaration.start, declaration.end..scope.end]
        .into_iter()
        .all(|range| {
            references.get(range).is_some_and(|code| {
                // Macro hygiene resolves local variables at the definition site, but functions at the call site.
                let used_by_macro = matches!(statement, syn::Stmt::Item(Item::Fn(_)))
                    && macro_references_function(code, name, macros);
                !used_by_macro && !references_callable(code, name)
            })
        })
}
