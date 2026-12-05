//! Runtime panic checks share one byte-aligned view of the parsed file. Const and static initializers
//! run at compile time, while a function, closure or future constructed there can still panic later.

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
    /// Restore the body of a nested `function`, which may be called at runtime. Returns unit.
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.within(function.block.as_ref(), false, |visitor, block| {
            visitor.visit_block(block)
        });
    }
}
