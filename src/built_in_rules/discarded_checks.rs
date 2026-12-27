//! Find standalone pattern checks in parsed Rust tests.

use super::*;
use syn::spanned::Spanned;
use syn::visit::Visit;

pub(crate) const ID: &str = "test-quality.discarded-check";

/// Inspect tests in `ast` and append each discarded check's location in `file` to `findings`. Returns unit.
pub(crate) fn analyse(file: &SourceFile, ast: &syn::File, findings: &mut Vec<Finding>) {
    if path_is_calibration_fixture(&file.display_path) {
        return;
    }
    TestFunctions {
        file,
        findings,
        shadowed: Shadowed {
            bare: ast
                .attrs
                .iter()
                .any(|attr| attr.path().is_ident("no_implicit_prelude")),
            ..Shadowed::default()
        },
    }
    .visit_items(&ast.items);
}

/// Visible names which may refer to a different macro or module.
#[derive(Clone, Copy, Default)]
struct Shadowed {
    bare: bool,
    std: bool,
    core: bool,
}

/// Collect the full source path and local name of each explicit import in `tree`.
/// `prefix` carries the parent path, including an absolute root. Appends pairs to `names` and returns unit.
fn collect_imports(tree: &syn::UseTree, prefix: &str, names: &mut Vec<(String, String)>) {
    let (ident, alias) = match tree {
        syn::UseTree::Group(group) => {
            for item in &group.items {
                collect_imports(item, prefix, names);
            }
            return;
        }
        syn::UseTree::Path(path) => {
            collect_imports(&path.tree, &format!("{prefix}{}::", path.ident), names);
            return;
        }
        syn::UseTree::Name(name) => (&name.ident, None),
        syn::UseTree::Rename(rename) => (&rename.ident, Some(&rename.rename)),
        syn::UseTree::Glob(_) => return,
    };
    let source = if ident == "self" {
        prefix.trim_end_matches("::").to_string()
    } else {
        format!("{prefix}{ident}")
    };
    let local = alias
        .map(ToString::to_string)
        .unwrap_or_else(|| source.rsplit("::").next().unwrap_or_default().to_string());
    names.push((source, local));
}

impl Shadowed {
    /// Return the bindings after module or block `items` introduce explicit imports and module names.
    fn with_items<'a>(mut self, items: impl Iterator<Item = &'a syn::Item>) -> Self {
        let mut names = Vec::new();
        for item in items {
            match item {
                syn::Item::Use(import) => collect_imports(
                    &import.tree,
                    if import.leading_colon.is_some() {
                        "::"
                    } else {
                        ""
                    },
                    &mut names,
                ),
                syn::Item::Mod(module) => {
                    self.std |= module.ident == "std";
                    self.core |= module.ident == "core";
                    self.bare |= module
                        .attrs
                        .iter()
                        .any(|attr| attr.path().is_ident("macro_use"));
                }
                syn::Item::ExternCrate(ext) => {
                    if let Some((_, alias)) = &ext.rename {
                        names.push((ext.ident.to_string(), alias.to_string()));
                    }
                    self.bare |= ext
                        .attrs
                        .iter()
                        .any(|attr| attr.path().is_ident("macro_use"));
                }
                _ => {}
            }
        }
        // A local module alias applies even when its use statement follows a grouped macro import.
        for (source, local) in &names {
            self.std |= local == "std" && source.trim_start_matches("::") != "std";
            self.core |= local == "core" && source.trim_start_matches("::") != "core";
        }
        self.bare |= names
            .iter()
            .any(|(source, local)| local == "matches" && !self.standard_path(source));
        self
    }

    /// Return true when `source` names the standard macro through a visible library path.
    fn standard_path(self, source: &str) -> bool {
        match source {
            "::std::matches" | "::core::matches" => true,
            "std::matches" => !self.std,
            "core::matches" => !self.core,
            _ => false,
        }
    }
}

/// Return true if `item` starts the textual scope of a competing macro definition.
fn defines_matches(item: &syn::Item) -> bool {
    matches!(item, syn::Item::Macro(item) if item.ident.as_ref().is_some_and(|name| name == "matches"))
}

struct TestFunctions<'a> {
    file: &'a SourceFile,
    findings: &'a mut Vec<Finding>,
    shadowed: Shadowed,
}

impl TestFunctions<'_> {
    /// Visit module `items` with their imports and the macro definitions preceding each test. Returns unit.
    fn visit_items(&mut self, items: &[syn::Item]) {
        let inherited = self.shadowed;
        self.shadowed = self.shadowed.with_items(items.iter());
        for item in items {
            self.shadowed.bare |= defines_matches(item);
            self.visit_item(item);
        }
        self.shadowed = inherited;
    }
}

impl<'ast> Visit<'ast> for TestFunctions<'_> {
    /// Enter inline `module` with its own bindings if it can compile for tests. Returns unit.
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !is_excluded_from_test_builds(&module.attrs) {
            if let Some((_, items)) = &module.content {
                self.visit_items(items);
            }
        }
    }

    /// Inspect `func` only when its attributes register a test that expects ordinary completion. Returns unit.
    fn visit_item_fn(&mut self, func: &'ast syn::ItemFn) {
        if !has_test_attr(&func.attrs)
            || is_excluded_from_test_builds(&func.attrs)
            || func
                .attrs
                .iter()
                .any(|attr| attr.path().is_ident("should_panic"))
        {
            return;
        }
        DiscardedStatements {
            file: self.file,
            findings: self.findings,
            shadowed: self.shadowed,
            symbol: func.sig.ident.to_string(),
        }
        .visit_block(&func.block);
    }
}

struct DiscardedStatements<'a> {
    file: &'a SourceFile,
    findings: &'a mut Vec<Finding>,
    shadowed: Shadowed,
    symbol: String,
}

impl<'ast> Visit<'ast> for DiscardedStatements<'_> {
    /// Leave nested item bodies to their own execution scope. Returns unit.
    fn visit_item(&mut self, _: &'ast syn::Item) {}
    /// Skip closure bodies whose execution the registration alone cannot establish. Returns unit.
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}

    /// Visit each statement in `block` under its visible imports and local macro declarations. Returns unit.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let inherited = self.shadowed;
        self.shadowed =
            self.shadowed
                .with_items(block.stmts.iter().filter_map(|stmt| match stmt {
                    syn::Stmt::Item(item) => Some(item),
                    _ => None,
                }));
        for stmt in &block.stmts {
            self.shadowed.bare |= matches!(stmt, syn::Stmt::Item(item) if defines_matches(item));
            self.visit_stmt(stmt);
        }
        self.shadowed = inherited;
    }

    /// Append a finding for `stmt` when its semicolon discards a standard-pattern candidate. Returns unit.
    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        let mac = match stmt {
            syn::Stmt::Macro(stmt) if stmt.semi_token.is_some() => Some(&stmt.mac),
            syn::Stmt::Expr(syn::Expr::Macro(expr), Some(_)) => Some(&expr.mac),
            _ => None,
        };
        if let Some(mac) = mac.filter(|mac| self.is_matches_candidate(&mac.path)) {
            self.findings.push(Finding::new(FindingDescriptor {
                rule_id: ID.to_owned(),
                message: "Standalone matches! has no consumer. If this is the standard pattern macro, a failed match will not fail the test.".into(),
                file_path: self.file.display_path.clone(),
                line: Some(mac.path.span().start().line),
                severity: Severity::Warning,
                pillar: Pillar::TestQuality,
                confidence: Confidence::Medium,
                symbol: Some(self.symbol.clone()),
                remediation: Some("Assert the match result with assert!(matches!(...)).".into()),
                metadata: json!({}),
            }));
        }
        syn::visit::visit_stmt(self, stmt);
    }
}

impl DiscardedStatements<'_> {
    /// Return true when `path` names the standard macro explicitly or has no visible competing binding.
    fn is_matches_candidate(&self, path: &syn::Path) -> bool {
        if path.is_ident("matches") {
            return !self.shadowed.bare;
        }
        let mut segments = path.segments.iter();
        match (segments.next(), segments.next(), segments.next()) {
            (Some(root), Some(name), None) if name.ident == "matches" => {
                let prefix = if path.leading_colon.is_some() {
                    "::"
                } else {
                    ""
                };
                self.shadowed
                    .standard_path(&format!("{prefix}{}::matches", root.ident))
            }
            _ => false,
        }
    }
}
