//! Find operations that can panic when the scanned program runs.
//!
//! Skip expressions evaluated at compile time, including inline const blocks inside ordinary functions.
//! A method, closure or future declared in an initializer can still run later, so its body remains eligible.

use super::*;
use std::borrow::Cow;
use std::ops::Range;

/// Mask compile-time initializers in `source` at the byte offsets used by `ast`.
///
/// Returns runtime source with literals intact so the unwrap rule can recognise fixed outcomes.
/// Dropping the same prefix as the parser preserves span offsets and leaves the shebang's newline.
pub(crate) fn runtime_panic_source<'a>(source: &'a str, ast: &syn::File) -> Cow<'a, str> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let source = source
        .strip_prefix(ast.shebang.as_deref().unwrap_or(""))
        .unwrap_or(source);
    let mut regions = EvaluationRegions::default();
    regions.visit_file(ast);
    let mut masked = Cow::Borrowed(source);
    for (range, compile_time) in regions.changes {
        if let Some(original) = source.get(range.clone()) {
            if compile_time {
                let blank: String = original
                    .bytes()
                    .map(|byte| if byte == b'\n' { '\n' } else { ' ' })
                    .collect();
                masked.to_mut().replace_range(range, &blank);
            } else {
                masked.to_mut().replace_range(range, original);
            }
        }
    }
    masked
}

/// Ordered changes in evaluation context. Inner runtime bodies restore their bytes after an enclosing initializer is blanked.
#[derive(Default)]
struct EvaluationRegions {
    compile_time: bool,
    changes: Vec<(Range<usize>, bool)>,
}

impl EvaluationRegions {
    /// Visit `node` under its `compile_time` setting, recording the span only when the context changes.
    /// `walk` visits its contents before the enclosing context resumes. Returns unit.
    fn within<T: Spanned>(
        &mut self,
        node: &T,
        compile_time: bool,
        walk: impl FnOnce(&mut Self, &T),
    ) {
        let previous = self.compile_time;
        if previous != compile_time {
            self.changes.push((node.span().byte_range(), compile_time));
        }
        self.compile_time = compile_time;
        walk(self, node);
        self.compile_time = previous;
    }
}

impl<'ast> Visit<'ast> for EvaluationRegions {
    /// Mask the compile-time expression in the const `item`. Returns unit.
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.within(item.expr.as_ref(), true, |visitor, expr| {
            visitor.visit_expr(expr)
        });
    }
    /// Exclude an inline const `expr` from runtime panic findings because Rust evaluates it at compile time. Returns unit.
    fn visit_expr_const(&mut self, expr: &'ast syn::ExprConst) {
        self.within(&expr.block, true, |visitor, block| {
            visitor.visit_block(block)
        });
    }
    /// Mask the static `item` initializer evaluated before runtime. Returns unit.
    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.within(item.expr.as_ref(), true, |visitor, expr| {
            visitor.visit_expr(expr)
        });
    }
    /// Mask the associated constant value in the impl `item`. Returns unit.
    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.within(&item.expr, true, |visitor, expr| visitor.visit_expr(expr));
    }
    /// Mask the trait constant's default value when `item` declares one. Returns unit.
    fn visit_trait_item_const(&mut self, item: &'ast syn::TraitItemConst) {
        if let Some((_, expr)) = &item.default {
            self.within(expr, true, |visitor, expr| visitor.visit_expr(expr));
        }
    }
    /// Restore the body of `closure`, which executes when called. Returns unit.
    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.within(closure.body.as_ref(), false, |visitor, expr| {
            visitor.visit_expr(expr)
        });
    }
    /// Restore the body of `future`, which executes when polled. Returns unit.
    fn visit_expr_async(&mut self, future: &'ast syn::ExprAsync) {
        self.within(&future.block, false, |visitor, block| {
            visitor.visit_block(block)
        });
    }
    /// Check an impl `method` for runtime panics even when it is declared inside a const initializer. Returns unit.
    fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
        self.within(&method.block, false, |visitor, block| {
            visitor.visit_block(block)
        });
    }
    /// Check a trait `method` for runtime panics in its default implementation. Returns unit.
    fn visit_trait_item_fn(&mut self, method: &'ast syn::TraitItemFn) {
        // A required method has no default body where the scan could find a panic.
        if let Some(body) = &method.default {
            self.within(body, false, |visitor, block| visitor.visit_block(block));
        }
    }
    /// Restore the body of a nested `function`, which may be called at runtime. Returns unit.
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.within(function.block.as_ref(), false, |visitor, block| {
            visitor.visit_block(block)
        });
    }
}
