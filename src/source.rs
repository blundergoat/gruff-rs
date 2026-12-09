//! Source records connect discovered files with parsed Rust and the scan report.
//!
//! A project scan records which files were selected before rules run.
//! A file scanned alone keeps production warnings when no parent module was selected.

use super::*;

#[derive(Clone)]
pub(crate) struct SourceFile {
    pub(crate) absolute_path: PathBuf,
    pub(crate) display_path: String,
    pub(crate) is_rust: bool,
    pub(crate) origin: SourceOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceOrigin {
    ExplicitFile,
    Directory,
}

/// One selected source as the rules see it during a scan.
///
/// A complete project scan can attach test-only ownership from a selected parent module.
/// A single-file scan carries no such ownership proof.
pub(crate) struct SourceUnit<'a> {
    pub(crate) file: &'a SourceFile,
    pub(crate) source: &'a str,
    pub(crate) rust_ast: Option<&'a syn::File>,
    pub(crate) external_test_module: bool,
    pub(crate) bounded_deep_scan: bool,
    line_starts: &'a OnceLock<Vec<usize>>,
}

pub(crate) struct ParsedSource {
    pub(crate) file: SourceFile,
    pub(crate) source: String,
    pub(crate) rust_ast: Option<syn::File>,
    pub(crate) bounded_deep_scan: bool,
    pub(crate) diagnostics: Vec<RunDiagnostic>,
    pub(crate) line_starts: OnceLock<Vec<usize>>,
}

impl ParsedSource {
    /// Pass the selected parent module's test-only ownership into rules for this source file.
    ///
    /// `external_test_module` says whether a selected parent module owns this file as test-only code; it is copied into the unit unchanged.
    ///
    /// Returns a `SourceUnit` borrowing this record's file, source text, optional AST and lazily filled line-start cache.
    pub(crate) fn as_source_unit(&self, external_test_module: bool) -> SourceUnit<'_> {
        SourceUnit {
            file: &self.file,
            source: &self.source,
            rust_ast: self.rust_ast.as_ref(),
            external_test_module,
            bounded_deep_scan: self.bounded_deep_scan,
            line_starts: &self.line_starts,
        }
    }
}

impl SourceUnit<'_> {
    /// Gives the line-start offsets of this unit's source, computing them with `crate::line_starts` on the first call.
    ///
    /// The cache is borrowed from the owning `ParsedSource`, so units built from the same record compute the offsets only once.
    ///
    /// Returns the cached slice of offsets exactly as `crate::line_starts` produced them for this source.
    pub(crate) fn line_starts(&self) -> &[usize] {
        self.line_starts
            .get_or_init(|| crate::line_starts(self.source))
            .as_slice()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProjectCoverage {
    pub(crate) discoverable_rust_files: BTreeSet<String>,
    pub(crate) analysed_rust_files: BTreeSet<String>,
    pub(crate) diff_selection_narrowed: bool,
    pub(crate) parse_incomplete: bool,
}

impl ProjectCoverage {
    /// Return whether `diagnostics` allow a whole-project scan to mark missing baseline findings as resolved.
    ///
    /// A nonfatal skip, such as invalid UTF-8 in a text file, still leaves open whether that file holds a reviewed finding.
    pub(crate) fn sources_complete(diagnostics: &[RunDiagnostic]) -> bool {
        !diagnostics.iter().any(|diagnostic| {
            diagnostic.is_failure()
                || matches!(
                    diagnostic.diagnostic_type.as_str(),
                    "read-error" | "read-skip-non-utf8" | "bounded-deep-scan"
                )
        })
    }

    /// Reports whether the scan saw only part of the project's Rust files or failed to parse a selected input.
    ///
    /// An incomplete parse always counts as partial; otherwise an empty analysed set does not.
    /// When files were analysed, a narrowed diff selection or any discoverable Rust file missing from the analysed set makes it partial.
    ///
    /// Returns `true` for an incomplete parse or partial coverage, and `false` otherwise, including a complete parse that analysed nothing.
    pub(crate) fn is_partial(&self) -> bool {
        if self.parse_incomplete {
            return true;
        }
        if self.analysed_rust_files.is_empty() {
            return false;
        }
        // Partial when any discoverable Rust file was not analysed - an explicit
        // scan whose set is not a subset of the universe (e.g. a named gitignored
        // file) is not authoritative either.
        self.diff_selection_narrowed
            || !self
                .discoverable_rust_files
                .is_subset(&self.analysed_rust_files)
    }

    /// Decide whether this run read enough of the project to count a missing reviewed finding as resolved, as gruff-py decides it.
    ///
    /// `paths` are the requested inputs, each joined to `project_root` as discovery joins it; `.`, `./` and `src/..` all name the root.
    /// Returns true when the coverage is not partial, no diff dropped a Rust file, and `paths` is empty or one resolves to the project root.
    /// Returns false otherwise, including when the project root cannot be canonicalized.
    pub(crate) fn covers_whole_project(&self, project_root: &Path, paths: &[PathBuf]) -> bool {
        // A diff that left out Rust files is partial even when it kept none, which `is_partial` treats as an empty, complete scan.
        if self.is_partial() || self.diff_selection_narrowed {
            return false;
        }
        if paths.is_empty() {
            return true;
        }
        let Ok(root) = std::fs::canonicalize(project_root) else {
            return false;
        };
        // A path that cannot be resolved, such as one that does not exist, never counts as naming the project root.
        paths.iter().any(|path| {
            std::fs::canonicalize(crate::absolutize(project_root, path))
                .is_ok_and(|resolved| resolved == root)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectContext {
    pub(crate) root_path: PathBuf,
    pub(crate) coverage: ProjectCoverage,
    pub(crate) manifest: Option<ManifestSummary>,
    pub(crate) lockfile: Option<LockfileSummary>,
    pub(crate) rust_sources: Vec<RustSourceSummary>,
    pub(crate) identifier_counts: BTreeMap<String, usize>,
    pub(crate) modules: Vec<ModuleSummary>,
    pub(crate) items: Vec<ItemSummary>,
    pub(crate) call_names: Vec<CallNameSummary>,
    pub(crate) diagnostics: Vec<RunDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManifestSummary {
    pub(crate) file_path: String,
    pub(crate) package_line: usize,
    pub(crate) package_name: Option<String>,
    pub(crate) package_description: Option<String>,
    pub(crate) package_license: Option<String>,
    pub(crate) dependencies: Vec<DependencySummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DependencySummary {
    pub(crate) name: String,
    pub(crate) section: String,
    pub(crate) line: usize,
    pub(crate) requirement: Option<String>,
    pub(crate) git: Option<String>,
    pub(crate) rev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockfileSummary {
    pub(crate) file_path: String,
    pub(crate) packages: Vec<LockedPackageSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockedPackageSummary {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) line: usize,
    pub(crate) source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RustSourceSummary {
    pub(crate) file_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleSummary {
    pub(crate) file_path: String,
    pub(crate) module_path: String,
    pub(crate) line: usize,
    pub(crate) public: bool,
    pub(crate) inline: bool,
    pub(crate) cfg_gated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItemSummary {
    pub(crate) file_path: String,
    pub(crate) module_path: String,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) container: Option<String>,
    pub(crate) line: usize,
    pub(crate) public: bool,
    pub(crate) externally_public: bool,
    pub(crate) cfg_gated: bool,
    pub(crate) test_context: bool,
    pub(crate) trait_impl: bool,
    /// Reached without a countable Rust reference: an export attribute, and for a fn also a harness entry,
    /// a foreign ABI or a compile-time `where` assertion (`is_reached_without_rust_reference`).
    pub(crate) exported_by_attr: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ProjectItemContext {
    pub(crate) public: bool,
    pub(crate) externally_public: bool,
    pub(crate) cfg_gated: bool,
    pub(crate) test_context: bool,
    pub(crate) container: Option<String>,
    pub(crate) trait_impl: bool,
    /// Reached without a countable Rust reference: an export attribute, and for a fn also a harness entry,
    /// a foreign ABI or a compile-time `where` assertion (`is_reached_without_rust_reference`).
    pub(crate) exported_by_attr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallNameSummary {
    pub(crate) file_path: String,
    pub(crate) name: String,
    pub(crate) line: usize,
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn coverage(discoverable: &[&str], analysed: &[&str]) -> ProjectCoverage {
        ProjectCoverage {
            discoverable_rust_files: discoverable.iter().map(|path| path.to_string()).collect(),
            analysed_rust_files: analysed.iter().map(|path| path.to_string()).collect(),
            diff_selection_narrowed: false,
            parse_incomplete: false,
        }
    }

    #[test]
    fn is_partial_flags_any_uncovered_discoverable_file() {
        // Full coverage: every discoverable file was analysed.
        assert!(!coverage(&["a.rs", "b.rs"], &["a.rs", "b.rs"]).is_partial());
        // Proper subset: a discoverable file was not analysed.
        assert!(coverage(&["a.rs", "b.rs"], &["a.rs"]).is_partial());
        // Superset: analysed covers all discoverable plus an out-of-walk extra.
        assert!(!coverage(&["a.rs"], &["a.rs", "extra.rs"]).is_partial());
        // Incomparable: an extra AND a missed discoverable file - still partial.
        assert!(coverage(&["a.rs", "b.rs"], &["a.rs", "extra.rs"]).is_partial());
        // Nothing analysed: treated as not-partial.
        assert!(!coverage(&["a.rs"], &[]).is_partial());
        // A selected Rust input that failed before producing any AST is partial.
        let mut failed_input = coverage(&["a.rs"], &[]);
        failed_input.parse_incomplete = true;
        assert!(failed_input.is_partial());
    }
}
