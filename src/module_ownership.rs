//! Work out which source files are compiled only for tests, from the `mod` declarations that load them.
//!
//! Moving `#[cfg(test)] mod tests { … }` into its own file should not change the user's report.
//! A file is test-only when it opens with `#![cfg(test)]`, or when every declaration that can load it is gated by
//! `#[cfg(test)]` or sits in a test-only file. A file that Cargo builds by itself, such as `src/bin/tool.rs`, is not.

use super::*;

/// How many macro calls and brackets deep to look for modules, because each one has its whole content parsed again.
const MAX_WRAPPED_LEVELS: usize = 8;

/// One `mod name;` declaration paired with a file it can load.
/// A file that opens with `#![cfg(test)]` is listed as its own child, because the gate stands in the file itself.
pub(crate) struct ModuleDeclaration {
    /// Display path of the file that holds the declaration.
    parent: String,
    /// Display path of a file the declaration can load. The file may not exist.
    child: String,
    /// True when the declaration itself compiles only for tests.
    is_test_only: bool,
}

/// Cargo entry points and paths where both default module files exist. Neither can inherit a test exemption.
pub(crate) struct ModuleLayout {
    roots: BTreeSet<String>,
    ambiguous: BTreeSet<String>,
}

impl ModuleLayout {
    /// Resolve target paths from `discovery` and Rust source `coverage`, without running Cargo.
    /// Returns None for a text-only scan (`parse_rust` is false), no Rust files or a manifest that
    /// cannot be read within the budget in `config` or parsed as TOML.
    pub(crate) fn read(
        discovery: &DiscoveryResult,
        coverage: &ProjectCoverage,
        config: &Config,
        parse_rust: bool,
    ) -> Option<Self> {
        if !parse_rust || coverage.analysed_rust_files.is_empty() {
            return None;
        }
        let sources = &coverage.discoverable_rust_files;
        let mut roots = BTreeSet::new();
        let mut disabled = BTreeSet::new();
        for file in discovery.module_context.iter().filter(|file| !file.is_rust) {
            let text = read_context_source(file, &config.deep_scan_budget)?;
            let manifest = toml::from_str::<toml::Value>(&text).ok()?;
            let directory = file
                .display_path
                .rsplit_once('/')
                .map_or("", |(dir, _)| dir);
            collect_targets(&manifest, directory, &mut roots, &mut disabled);
        }
        let mut ambiguous = BTreeSet::new();
        for source in sources {
            if is_automatic_target(source, &disabled) {
                roots.insert(source.clone());
            }
            if let Some(stem) = source.strip_suffix(".rs") {
                let other = format!("{stem}/mod.rs");
                if sources.contains(&other) {
                    ambiguous.insert(source.clone());
                    ambiguous.insert(other);
                }
            }
        }
        Some(Self { roots, ambiguous })
    }

    /// Returns true when the file at `path` loads its child modules from its own directory as a crate root.
    pub(crate) fn is_root(&self, path: &str) -> bool {
        self.roots.contains(path) || matches!(path, "lib.rs" | "main.rs")
    }

    /// Returns true when a parent declaration could prove that `path` is test-only.
    pub(crate) fn can_inherit(&self, path: &str) -> bool {
        !self.is_root(path) && !self.ambiguous.contains(path)
    }
}

/// Read a context `file` admitted by discovery. A partial read cannot rule out another production owner.
/// Returns the text, or None for a failed read, invalid source or a file over the configured `budget`.
pub(crate) fn read_context_source(file: &SourceFile, budget: &DeepScanBudget) -> Option<String> {
    use std::io::Read;
    let mut text = String::new();
    let limit = if budget.enabled {
        budget.max_bytes.saturating_add(1)
    } else {
        usize::MAX
    };
    fs::File::open(&file.absolute_path)
        .ok()?
        .take(limit as u64)
        .read_to_string(&mut text)
        .ok()?;
    if budget.enabled && (text.len() > budget.max_bytes || text.lines().count() > budget.max_lines)
    {
        return None;
    }
    (!text.contains('\0')).then_some(text)
}

/// Resolve explicit target `roots` in `manifest` relative to the package `directory`, even in a workspace.
/// Record folders with automatic discovery turned off in `disabled`. Returns unit.
fn collect_targets(
    manifest: &toml::Value,
    directory: &str,
    roots: &mut BTreeSet<String>,
    disabled: &mut BTreeSet<String>,
) {
    let package = manifest.get("package");
    let mut add = |value: &toml::Value| {
        if let Some(path) = value.as_str() {
            roots.insert(join_path(directory, path));
        }
    };
    if let Some(build) = package.and_then(|table| table.get("build")) {
        add(build);
    }
    for kind in ["lib", "bin", "example", "test", "bench"] {
        let Some(target) = manifest.get(kind) else {
            continue;
        };
        for table in target
            .as_array()
            .map_or(std::slice::from_ref(target), Vec::as_slice)
        {
            if let Some(path) = table.get("path") {
                add(path);
            }
        }
    }
    for (key, folder) in [
        ("autobins", "src/bin"),
        ("autoexamples", "examples"),
        ("autotests", "tests"),
        ("autobenches", "benches"),
    ] {
        if package
            .and_then(|table| table.get(key))
            .and_then(toml::Value::as_bool)
            == Some(false)
        {
            disabled.insert(join_path(directory, folder));
        }
    }
}

/// Returns true for a conventional Cargo target at `path`, except in folders listed in `disabled`.
fn is_automatic_target(path: &str, disabled: &BTreeSet<String>) -> bool {
    let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(name, "lib.rs" | "main.rs") && Path::new(folder).ends_with("src") {
        return true;
    }
    if name == "build.rs" && !folder.split('/').any(|part| part == "src") {
        return true;
    }
    let target_folder = |dir: &str| {
        let path = Path::new(dir);
        !disabled.contains(dir)
            && (path.ends_with("src/bin")
                || (!dir.split('/').any(|part| part == "src")
                    && ["examples", "tests", "benches"]
                        .iter()
                        .any(|name| path.ends_with(name))))
    };
    target_folder(folder)
        || (name == "main.rs"
            && folder
                .rsplit_once('/')
                .is_some_and(|(parent, _)| target_folder(parent)))
}

/// List the files that the out-of-line modules of one parsed file can load.
///
/// `file` holds the declarations, `ast` is its syntax tree and `layout` identifies Cargo roots.
/// Returns one entry per candidate file, so `mod client;` yields both `client.rs` and `client/mod.rs`.
pub(crate) fn module_declarations(
    file: &SourceFile,
    ast: &syn::File,
    layout: &ModuleLayout,
) -> Vec<ModuleDeclaration> {
    let path = normalize_report_path(&file.display_path);
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
    // Crate roots, including named binaries, load children beside the root file.
    let child_directory = if name == "mod.rs" || layout.is_root(&path) {
        directory.to_string()
    } else {
        join_path(directory, name.trim_end_matches(".rs"))
    };
    let is_test_only = has_cfg_test_attr(&ast.attrs);
    let mut loaded = Vec::new();
    if is_test_only {
        loaded.push((path.clone(), true));
    }
    let scope = ModuleScope {
        source: directory,
        attributes: directory,
        children: &child_directory,
        test_only: is_test_only,
    };
    collect_loaded_files(&ast.items, scope, MAX_WRAPPED_LEVELS, &mut loaded);
    loaded
        .into_iter()
        .map(|(child, is_test_only)| ModuleDeclaration {
            parent: path.clone(),
            child,
            is_test_only,
        })
        .collect()
}

/// Find the files that no production build compiles.
///
/// `declarations` must cover every file that could own a module, or a missing production owner would go unnoticed.
/// The `layout` rules out independent targets and ambiguous module paths.
/// Returns the display paths proved test-only; a file without a declaration is never included.
pub(crate) fn test_only_files(
    declarations: &[ModuleDeclaration],
    layout: &ModuleLayout,
) -> BTreeSet<String> {
    // The files that each file loads in production, and how many such loads of a file are not proved to be test-only yet.
    let mut loads: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut unproved: BTreeMap<&str, usize> = BTreeMap::new();
    let mut proved: Vec<&str> = Vec::new();
    for declaration in declarations {
        let (parent, child) = (declaration.parent.as_str(), declaration.child.as_str());
        let count = unproved.entry(child).or_default();
        if !declaration.is_test_only {
            *count += 1;
            loads.entry(parent).or_default().push(child);
        } else if parent == child {
            // A gate inside the file holds whoever loads it.
            proved.push(child);
        }
    }
    let is_free = |child: &str, count: usize| count == 0 && layout.can_inherit(child);
    proved.extend(
        unproved
            .iter()
            .filter(|(child, count)| is_free(child, **count))
            .map(|(child, _)| *child),
    );
    // Each proved file frees the files that it loads, so tests/mod.rs covers tests/queue.rs.
    let mut test_only = BTreeSet::new();
    while let Some(file) = proved.pop() {
        if !test_only.insert(file.to_string()) {
            continue;
        }
        for child in loads.remove(file).unwrap_or_default() {
            let count = unproved.entry(child).or_default();
            *count = count.saturating_sub(1);
            if is_free(child, *count) {
                proved.push(child);
            }
        }
    }
    test_only
}

/// Paths for one module scope. Inline modules change the base of a path attribute, while
/// include! always starts beside the source file.
#[derive(Clone, Copy)]
struct ModuleScope<'a> {
    source: &'a str,
    attributes: &'a str,
    children: &'a str,
    test_only: bool,
}

/// Append the files that `items` in this `scope` can load to `loaded`, with their test gates.
/// `levels` bounds the work spent opening macros. Returns unit.
fn collect_loaded_files(
    items: &[Item],
    scope: ModuleScope<'_>,
    levels: usize,
    loaded: &mut Vec<(String, bool)>,
) {
    for item in items {
        match item {
            Item::Mod(module) => collect_module(module, scope, levels, loaded),
            Item::Macro(call) => {
                let test_only = scope.test_only || has_cfg_test_attr(&call.attrs);
                if call.mac.path.is_ident("include") {
                    if let Ok(path) = call.mac.parse_body::<syn::LitStr>() {
                        loaded.push((join_path(scope.source, &path.value()), test_only));
                    }
                } else if levels > 0 {
                    collect_loaded_files(
                        &wrapped_items(call.mac.tokens.clone(), levels - 1),
                        ModuleScope { test_only, ..scope },
                        levels - 1,
                        loaded,
                    );
                }
            }
            _ => {}
        }
    }
}

/// Record the paths of `module` in `loaded`, relative to its enclosing `scope`.
/// Nested items inherit the remaining macro `levels` and the enclosing test gate. Returns unit.
fn collect_module(
    module: &syn::ItemMod,
    scope: ModuleScope<'_>,
    levels: usize,
    loaded: &mut Vec<(String, bool)>,
) {
    let test_only = scope.test_only || has_cfg_test_attr(&module.attrs);
    let name = module.ident.to_string();
    let name = name.trim_start_matches("r#");
    if let Some((_, nested)) = &module.content {
        let directory = join_path(scope.children, name);
        let nested_scope = ModuleScope {
            source: scope.source,
            attributes: &directory,
            children: &directory,
            test_only,
        };
        collect_loaded_files(nested, nested_scope, levels, loaded);
        return;
    }
    let overrides = module
        .attrs
        .iter()
        .flat_map(|attr| path_overrides(&attr.meta));
    loaded.extend(overrides.map(|path| (join_path(scope.attributes, &path), test_only)));
    // A conditional override leaves the default location in use when its condition is false.
    if !module.attrs.iter().any(|attr| attr.path().is_ident("path")) {
        let defaults = [format!("{name}.rs"), format!("{name}/mod.rs")];
        loaded.extend(defaults.map(|path| (join_path(scope.children, &path), test_only)));
    }
}

/// Parse the items that a macro call wraps, as in `cfg_rt! { mod task; }` or the branches of `cfg_if!`.
///
/// `tokens` is the content of the call or of a group inside it, and `levels` says how many groups deeper to look.
/// Returns the items found, and nothing for content that is not made of items.
fn wrapped_items(tokens: proc_macro2::TokenStream, levels: usize) -> Vec<Item> {
    if let Ok(content) = syn::parse2::<syn::File>(tokens.clone()) {
        return content.items;
    }
    if levels == 0 {
        return Vec::new();
    }
    tokens
        .into_iter()
        .filter_map(|token| match token {
            proc_macro2::TokenTree::Group(group) => Some(group.stream()),
            _ => None,
        })
        .flat_map(|content| wrapped_items(content, levels - 1))
        .collect()
}

/// Read the file names an attribute gives a module, through `#[path = "…"]` or a `cfg_attr` that adds one.
///
/// `meta` is the attribute's content.
/// Returns the literal paths, and nothing for any other attribute.
fn path_overrides(meta: &syn::Meta) -> Vec<String> {
    match meta {
        syn::Meta::NameValue(pair) if pair.path.is_ident("path") => match &pair.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(path),
                ..
            }) => vec![path.value()],
            _ => Vec::new(),
        },
        syn::Meta::List(list) if list.path.is_ident("cfg_attr") => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            // The first argument is the condition, and the rest are the attributes it adds.
            .map(|added| added.iter().skip(1).flat_map(path_overrides).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Join a relative path to a directory without reading the file system.
///
/// `directory` may be empty for the project root, and `relative` may climb out of it with `..`.
/// Returns the path with forward slashes, comparable with a display path.
fn join_path(directory: &str, relative: &str) -> String {
    let relative = relative.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in directory.split('/').chain(relative.split('/')) {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}
