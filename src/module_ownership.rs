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

/// Pick the files that a partial scan must also read to learn whether a selected file is test-only.
///
/// `project_files` are the project's Rust files and `selected` holds the display paths being scanned.
/// Returns the unselected files that could declare a selected one as a module, and nothing for a whole-project scan.
pub(crate) fn possible_module_owners(
    project_files: Vec<SourceFile>,
    selected: &BTreeSet<String>,
) -> Vec<SourceFile> {
    let (children, mut others): (Vec<SourceFile>, Vec<SourceFile>) = project_files
        .into_iter()
        .partition(|file| selected.contains(&file.display_path));
    if others.is_empty() {
        return others;
    }
    let mut owners = BTreeSet::new();
    let mut directories = BTreeSet::new();
    for file in &children {
        // Any Rust sibling can load tests.rs through a path attribute, even when its module has another name.
        if file.absolute_path.ends_with("tests.rs") {
            directories.extend(file.absolute_path.parent());
        }
        // An owner sits beside its modules or beside their folder, and a test-only owner covers the modules below it.
        for folder in file.absolute_path.ancestors().skip(1) {
            owners.extend(["lib.rs", "main.rs", "mod.rs"].map(|name| folder.join(name)));
            owners.insert(folder.with_extension("rs"));
        }
    }
    others.retain(|file| {
        let directory = file.absolute_path.parent();
        owners.contains(&file.absolute_path)
            || directory.is_some_and(|directory| directories.contains(directory))
    });
    others
}

/// List the files that the out-of-line modules of one parsed file can load.
///
/// `file` holds the declarations and `ast` is its syntax tree.
/// Returns one entry per candidate file, so `mod client;` yields both `client.rs` and `client/mod.rs`.
pub(crate) fn module_declarations(file: &SourceFile, ast: &syn::File) -> Vec<ModuleDeclaration> {
    let path = normalize_report_path(&file.display_path);
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
    // `mod x;` in client.rs loads client/x.rs, while the same line in lib.rs, main.rs or mod.rs loads x.rs beside it.
    let child_directory = match name {
        "lib.rs" | "main.rs" | "mod.rs" => directory.to_string(),
        _ => join_path(directory, name.trim_end_matches(".rs")),
    };
    let is_test_only = has_cfg_test_attr(&ast.attrs);
    let mut loaded = Vec::new();
    if is_test_only {
        loaded.push((path.clone(), true));
    }
    collect_loaded_files(
        &ast.items,
        directory,
        &child_directory,
        is_test_only,
        MAX_WRAPPED_LEVELS,
        &mut loaded,
    );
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
/// Returns the display paths proved test-only; a file without a declaration is never included.
pub(crate) fn test_only_files(declarations: &[ModuleDeclaration]) -> BTreeSet<String> {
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
    let is_free = |child: &str, count: usize| count == 0 && !is_built_by_cargo(child);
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

/// Report whether Cargo builds the file at display path `path` by itself, even when a test module loads it too.
///
/// Returns true for the usual places of a library, a program, an example and a build script, and false for a place that only a manifest names.
fn is_built_by_cargo(path: &str) -> bool {
    let parts: Vec<&str> = path.rsplit('/').collect();
    let is_outside_src = !parts.contains(&"src");
    match parts.as_slice() {
        ["lib.rs" | "main.rs", "src", ..]
        | [_, "bin", "src", ..]
        | ["main.rs", _, "bin", "src", ..] => true,
        ["build.rs", ..] | [_, "examples", ..] | ["main.rs", _, "examples", ..] => is_outside_src,
        _ => false,
    }
}

/// Append each file the modules in `items` can load to `loaded`, with whether that load happens only in tests.
///
/// `directory` is where a `#[path]` attribute starts and `child_directory` is where a plain `mod name;` looks.
/// `is_test_only` says whether an enclosing inline module is already test code, and `levels` how many macro calls deeper to look.
/// Returns unit.
fn collect_loaded_files(
    items: &[Item],
    directory: &str,
    child_directory: &str,
    is_test_only: bool,
    levels: usize,
    loaded: &mut Vec<(String, bool)>,
) {
    for item in items {
        let module = match item {
            Item::Mod(module) => module,
            Item::Macro(call) if levels > 0 => {
                collect_loaded_files(
                    &wrapped_items(call.mac.tokens.clone(), levels - 1),
                    directory,
                    child_directory,
                    is_test_only || has_cfg_test_attr(&call.attrs),
                    levels - 1,
                    loaded,
                );
                continue;
            }
            _ => continue,
        };
        let is_test_only = is_test_only || has_cfg_test_attr(&module.attrs);
        let name = module.ident.to_string();
        let name = name.trim_start_matches("r#");
        if let Some((_, nested)) = &module.content {
            let nested_directory = join_path(child_directory, name);
            collect_loaded_files(
                nested,
                &nested_directory,
                &nested_directory,
                is_test_only,
                levels,
                loaded,
            );
            continue;
        }
        let overrides = module
            .attrs
            .iter()
            .flat_map(|attr| path_overrides(&attr.meta));
        loaded.extend(overrides.map(|path| (join_path(directory, &path), is_test_only)));
        // A conditional path leaves the default location in use whenever its condition is false.
        if !module.attrs.iter().any(|attr| attr.path().is_ident("path")) {
            let defaults = [format!("{name}.rs"), format!("{name}/mod.rs")];
            loaded.extend(defaults.map(|path| (join_path(child_directory, &path), is_test_only)));
        }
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
