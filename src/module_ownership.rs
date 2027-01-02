//! Work out which source files are compiled only for tests, from the `mod` declarations that load them.
//!
//! Moving `#[cfg(test)] mod tests { … }` into its own file should not change the user's report.
//! A file is test-only when it opens with `#![cfg(test)]`, or when every declaration that can load it is gated by
//! `#[cfg(test)]` or sits in a test-only file. A file that Cargo builds by itself, such as `src/bin/tool.rs`, is not.

use super::*;

/// How many macro calls and brackets deep to look for modules, because each one has its whole content parsed again.
const MAX_WRAPPED_LEVELS: usize = 8;

/// How many places the files of an inline module can have, because each conditional `path` attribute around them multiplies the number.
const MAX_MODULE_PLACES: usize = 16;

/// One `mod name;` declaration paired with a file it can load.
/// A file that opens with `#![cfg(test)]` is listed as its own child, because the gate stands in the file itself.
pub(crate) struct ModuleDeclaration {
    /// Display path of the file that holds the declaration.
    parent: String,
    /// How the source names the child; a computed include has no proven path.
    target: ModuleTarget,
    /// Child path when the parent itself was loaded with a path attribute.
    beside_owner: Option<String>,
    /// True when the declaration itself compiles only for tests.
    is_test_only: bool,
}

enum ModuleTarget {
    Ordinary(String),
    PathAttribute(String),
    ComputedInclude,
}

impl ModuleTarget {
    /// Returns the display path when the source names it literally.
    fn path(&self) -> Option<&str> {
        match self {
            Self::Ordinary(path) | Self::PathAttribute(path) => Some(path),
            Self::ComputedInclude => None,
        }
    }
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
    let limit = if budget.enabled {
        budget.max_bytes.saturating_add(1)
    } else {
        usize::MAX
    };
    let source = fs::File::open(&file.absolute_path).ok()?;
    let expected = source.metadata().map_or(0, |metadata| metadata.len());
    // Room for the whole file avoids reading it in 32-byte steps.
    let room = usize::try_from(expected).map_or(0, |size| size.min(limit).min(1 << 24) + 1);
    let mut text = String::with_capacity(room);
    source.take(limit as u64).read_to_string(&mut text).ok()?;
    if budget.enabled && (text.len() > budget.max_bytes || text.lines().count() > budget.max_lines)
    {
        return None;
    }
    (!text.contains('\0')).then_some(text)
}

/// The modules one file's text could load, read without parsing it.
pub(crate) struct NamedLoads {
    /// The file can load a path its module names do not show, through `include!`, a `path` attribute or an unusual spelling.
    anywhere: bool,
    /// Every name that follows the word `mod`.
    names: BTreeSet<String>,
}

/// Return each occurrence of a whole ASCII `word` in `text`, paired with its byte offset and the following text.
fn whole_words<'a>(text: &'a str, word: &'static str) -> impl Iterator<Item = (usize, &'a str)> {
    let bytes = text.as_bytes();
    text.match_indices(word).filter_map(move |(start, _)| {
        let end = start + word.len();
        let whole = (start == 0 || !is_word(bytes[start - 1]))
            && !bytes.get(end).copied().is_some_and(is_word);
        whole.then(|| (start, next_token(&text[end..])))
    })
}

/// Returns true when `byte` can be part of an ASCII identifier.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Returns true when a comment or a non-ASCII token in `rest` requires a full parse.
fn needs_parse(rest: &str) -> bool {
    rest.starts_with('/') || rest.starts_with(|first: char| !first.is_ascii())
}

/// List the modules that `text` could load. Comments and strings count too, so it can only name too many.
///
/// Returns the names after `mod`, and whether the file may load a path those names do not show.
pub(crate) fn named_loads(text: &str) -> NamedLoads {
    let mut anywhere =
        whole_words(text, "include").any(|(_, rest)| needs_parse(rest) || rest.starts_with('!'));
    let mut names = BTreeSet::new();
    for (_, rest) in whole_words(text, "mod") {
        let name = rest.strip_prefix("r#").unwrap_or(rest);
        let length = name.bytes().take_while(|byte| is_word(*byte)).count();
        anywhere |= needs_parse(rest) || name[length..].starts_with(|next: char| !next.is_ascii());
        if length > 0 {
            names.insert(name[..length].to_owned());
        }
    }
    anywhere |= !names.is_empty() && may_override_path(text);
    NamedLoads { anywhere, names }
}

/// Returns true if `text` may contain a path attribute, including one inside cfg_attr.
fn may_override_path(text: &str) -> bool {
    whole_words(text, "path").any(|(start, rest)| {
        // Attribute names follow punctuation. Skip assignments such as `let path = ...`.
        let previous = text[..start].trim_end_matches([' ', '\t']);
        let follows_word = previous.ends_with(|last: char| {
            last.is_ascii_alphanumeric() || matches!(last, '_' | '{' | '.')
        });
        !follows_word && (needs_parse(rest) || rest.starts_with('='))
    })
}

/// Returns `text` after leading ASCII white space. A comment makes the caller request a full parse.
fn next_token(text: &str) -> &str {
    // Rust also counts a vertical tab as white space.
    let is_space = |next: char| next.is_ascii_whitespace() || next == '\u{b}';
    text.trim_start_matches(is_space)
}

/// Files whose owners are wanted, by the module name that loads each one.
pub(crate) struct SoughtModules<'a> {
    folders: BTreeMap<&'a str, Vec<&'a str>>,
}

impl<'a> SoughtModules<'a> {
    /// Returns the sought modules for the display paths in `paths`; `a/b/mod.rs` and `a/b.rs` are both loaded as `b`.
    pub(crate) fn new(paths: &'a [String]) -> Self {
        let mut folders: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for path in paths {
            let (folder, file) = path.rsplit_once('/').unwrap_or(("", path));
            let stem = file.strip_suffix(".rs").unwrap_or(file);
            folders.entry(stem).or_default().push(folder);
            if stem == "mod" {
                let (above, name) = folder.rsplit_once('/').unwrap_or(("", folder));
                folders.entry(name).or_default().push(above);
            }
        }
        Self { folders }
    }

    /// Returns true when the file at `owner`, which declares modules described by `loads`, could load a sought file in or below its folder.
    pub(crate) fn can_be_loaded_by(&self, owner: &str, loads: &NamedLoads) -> bool {
        let folder = owner.rsplit_once('/').map_or("", |(folder, _)| folder);
        loads.anywhere
            || loads
                .names
                .iter()
                .filter_map(|name| self.folders.get(name.as_str()))
                .flatten()
                .any(|sought| folder.is_empty() || Path::new(sought).starts_with(folder))
    }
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
        directory
    } else {
        path.strip_suffix(".rs").unwrap_or(&path)
    };
    let scope = ModuleScope::of_file(directory, child_directory, has_cfg_test_attr(&ast.attrs));
    let beside_scope = ModuleScope {
        children: directory,
        ..scope
    };
    let mut beside = (child_directory != directory)
        .then(|| loaded_targets(&ast.items, beside_scope))
        .into_iter()
        .flatten();
    let mut declarations: Vec<_> = loaded_targets(&ast.items, scope)
        .into_iter()
        .map(|(target, is_test_only)| ModuleDeclaration {
            parent: path.clone(),
            beside_owner: beside.next().and_then(|(other, _)| {
                other
                    .path()
                    .filter(|child| Some(*child) != target.path())
                    .map(str::to_owned)
            }),
            target,
            is_test_only,
        })
        .collect();
    if scope.test_only {
        declarations.push(ModuleDeclaration {
            parent: path.clone(),
            target: ModuleTarget::Ordinary(path),
            beside_owner: None,
            is_test_only: true,
        });
    }
    declarations
}

/// Returns the module targets and their test gates in source order for the given `items` and `scope`.
fn loaded_targets(items: &[Item], scope: ModuleScope<'_>) -> Vec<(ModuleTarget, bool)> {
    let mut targets = Vec::new();
    collect_loaded_files(items, scope, MAX_WRAPPED_LEVELS, &mut targets);
    targets
}

/// Files that can be loaded beside a path attribute or under the ordinary module directory.
struct OwnerPaths<'a> {
    by_path: BTreeSet<&'a str>,
    ordinary: BTreeSet<&'a str>,
}

impl<'a> OwnerPaths<'a> {
    /// Returns the possible ways the `declarations` can load each parent file.
    fn from_declarations(declarations: &'a [ModuleDeclaration]) -> Self {
        let mut by_path = BTreeSet::new();
        let mut ordinary = BTreeSet::new();
        for declaration in declarations {
            let owners = match &declaration.target {
                ModuleTarget::PathAttribute(_) => &mut by_path,
                ModuleTarget::Ordinary(path) if path != &declaration.parent => &mut ordinary,
                _ => continue,
            };
            owners.extend(declaration.target.path());
            owners.extend(declaration.beside_owner.as_deref());
        }
        Self { by_path, ordinary }
    }

    /// Returns each child that the `declaration` can load, including ordinary children of a root in `layout`.
    fn children(
        &self,
        declaration: &'a ModuleDeclaration,
        layout: &ModuleLayout,
    ) -> [Option<&'a str>; 2] {
        let parent = declaration.parent.as_str();
        let primary = declaration.target.path();
        if let Some(beside) = declaration
            .beside_owner
            .as_deref()
            .filter(|_| self.by_path.contains(parent))
        {
            let ordinary = self.ordinary.contains(parent) || layout.is_root(parent);
            return [primary.filter(|_| ordinary), Some(beside)];
        }
        [primary, None]
    }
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
    let owners = OwnerPaths::from_declarations(declarations);
    for declaration in declarations {
        let parent = declaration.parent.as_str();
        for child in owners.children(declaration, layout).into_iter().flatten() {
            let count = unproved.entry(child).or_default();
            if !declaration.is_test_only {
                *count += 1;
                loads.entry(parent).or_default().push(child);
            } else if parent == child {
                // A gate inside the file holds whoever loads it.
                proved.push(child);
            }
        }
    }
    let file_gates: BTreeSet<_> = proved.iter().map(|path| (*path).to_owned()).collect();
    let test_only = inherit_test_gates(layout, loads, unproved, proved);
    if declarations.iter().any(|declaration| {
        matches!(declaration.target, ModuleTarget::ComputedInclude)
            && !declaration.is_test_only
            && !test_only.contains(&declaration.parent)
    }) {
        return file_gates;
    }
    test_only
}

/// Returns all files reachable only through test gates in the module `layout`.
/// Starting from `proved`, each parent frees its `loads` until their count of `unproved` owners reaches zero.
fn inherit_test_gates<'a>(
    layout: &ModuleLayout,
    mut loads: BTreeMap<&'a str, Vec<&'a str>>,
    mut unproved: BTreeMap<&'a str, usize>,
    mut proved: Vec<&'a str>,
) -> BTreeSet<String> {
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
    /// How many scopes like this one the conditional path attributes around it lead to.
    places: usize,
}

impl<'a> ModuleScope<'a> {
    /// Returns the scope of a whole file in `directory`, whose ordinary modules are in `children`.
    /// Everything in it is gated when the file is `test_only`.
    fn of_file(directory: &'a str, children: &'a str, test_only: bool) -> Self {
        Self {
            source: directory,
            attributes: directory,
            children,
            test_only,
            places: 1,
        }
    }
}

/// Append the files that `items` in this `scope` can load to `loaded`, with their test gates.
/// `levels` bounds the work spent opening macros. Returns unit.
fn collect_loaded_files(
    items: &[Item],
    scope: ModuleScope<'_>,
    levels: usize,
    loaded: &mut Vec<(ModuleTarget, bool)>,
) {
    for item in items {
        match item {
            Item::Mod(module) => collect_module(module, scope, levels, loaded),
            Item::Macro(call) => {
                let test_only = scope.test_only || has_cfg_test_attr(&call.attrs);
                if call.mac.path.is_ident("include") {
                    record_include(&call.mac, scope.source, test_only, loaded);
                } else if levels > 0 {
                    collect_loaded_files(
                        &wrapped_items(call.mac.tokens.clone(), levels - 1),
                        ModuleScope { test_only, ..scope },
                        levels - 1,
                        loaded,
                    );
                }
            }
            _ => {
                use syn::visit::Visit;
                let mut nested = BlockModules {
                    scope,
                    levels,
                    loaded,
                };
                nested.visit_item(item);
            }
        }
    }
}

/// Blocks can declare a module or include a source file without making it a top-level item.
struct BlockModules<'a, 'b> {
    scope: ModuleScope<'a>,
    levels: usize,
    loaded: &'b mut Vec<(ModuleTarget, bool)>,
}

impl<'ast> syn::visit::Visit<'ast> for BlockModules<'_, '_> {
    /// Record a block-local module using the containing source's directories. Returns unit.
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        collect_module(module, self.scope, self.levels, self.loaded);
    }

    /// Walk the function body under its own conditional compilation gate. Returns unit.
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let previous = self.scope.test_only;
        self.scope.test_only |= has_cfg_test_attr(&function.attrs);
        self.visit_block(&function.block);
        self.scope.test_only = previous;
    }

    /// Associated items inherit the compilation gate of the enclosing impl `item`. Returns unit.
    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let previous = self.scope.test_only;
        self.scope.test_only |= has_cfg_test_attr(&item.attrs);
        syn::visit::visit_item_impl(self, item);
        self.scope.test_only = previous;
    }

    /// The method may be test-only even when its impl is compiled in production. Returns unit.
    fn visit_impl_item_fn(&mut self, method: &'ast syn::ImplItemFn) {
        let previous = self.scope.test_only;
        self.scope.test_only |= has_cfg_test_attr(&method.attrs);
        self.visit_block(&method.block);
        self.scope.test_only = previous;
    }

    /// Record an include macro call inside an expression or statement. Returns unit.
    fn visit_macro(&mut self, call: &'ast syn::Macro) {
        if call.path.is_ident("include") {
            record_include(call, self.scope.source, self.scope.test_only, self.loaded);
        }
    }
}

/// Append an include call to the loaded targets, resolving literals against the source directory and retaining its test_only gate. Returns unit.
fn record_include(
    call: &syn::Macro,
    directory: &str,
    test_only: bool,
    loaded: &mut Vec<(ModuleTarget, bool)>,
) {
    let target = call
        .parse_body::<syn::LitStr>()
        .map_or(ModuleTarget::ComputedInclude, |path| {
            ModuleTarget::Ordinary(join_path(directory, &path.value()))
        });
    loaded.push((target, test_only));
}

/// Record the paths of `module` in `loaded`, relative to its enclosing `scope`.
/// Nested items inherit the remaining macro `levels` and the enclosing test gate. Returns unit.
fn collect_module(
    module: &syn::ItemMod,
    scope: ModuleScope<'_>,
    levels: usize,
    loaded: &mut Vec<(ModuleTarget, bool)>,
) {
    let test_only = scope.test_only || has_cfg_test_attr(&module.attrs);
    let name = module.ident.to_string();
    let name = name.trim_start_matches("r#");
    let mut overrides: Vec<String> = module
        .attrs
        .iter()
        .flat_map(|attr| path_overrides(&attr.meta))
        .map(|path| join_path(scope.attributes, &path))
        .collect();
    // A conditional override leaves the default location in use when its condition is false.
    let has_default = !module.attrs.iter().any(|attr| attr.path().is_ident("path"));
    if let Some((_, nested)) = &module.content {
        // The path of an inline module names the folder of its files.
        if has_default || overrides.is_empty() {
            overrides.push(join_path(scope.children, name));
        }
        let scope = ModuleScope { test_only, ..scope };
        return collect_inline_module(nested, &overrides, scope, levels, loaded);
    }
    loaded.extend(
        overrides
            .into_iter()
            .map(|path| (ModuleTarget::PathAttribute(path), test_only)),
    );
    if has_default {
        let defaults = [format!("{name}.rs"), format!("{name}/mod.rs")];
        loaded.extend(defaults.map(|path| {
            (
                ModuleTarget::Ordinary(join_path(scope.children, &path)),
                test_only,
            )
        }));
    }
}

/// Record in `loaded` what the `items` of an inline module load from each of the `directories` that can hold its files.
/// The enclosing `scope` already has the module's own test gate, and `levels` bounds the work on macros. Returns unit.
fn collect_inline_module(
    items: &[Item],
    directories: &[String],
    scope: ModuleScope<'_>,
    levels: usize,
    loaded: &mut Vec<(ModuleTarget, bool)>,
) {
    let places = scope.places.saturating_mul(directories.len());
    if places > MAX_MODULE_PLACES {
        // Any file could be the one that it loads, as for an include with a computed path.
        loaded.push((ModuleTarget::ComputedInclude, scope.test_only));
        return;
    }
    for directory in directories {
        let nested_scope = ModuleScope {
            attributes: directory,
            children: directory,
            places,
            ..scope
        };
        collect_loaded_files(items, nested_scope, levels, loaded);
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
