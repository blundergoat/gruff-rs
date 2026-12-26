//! Refuse to retire reviews when the new scan cannot account for them.
use super::*;

/// The files, settings and partial scans behind one proposed save.
struct Coverage<'a> {
    root: &'a Path,
    config: &'a Config,
    scanned: BTreeSet<String>,
    ignored: &'a [String],
    diagnostics: &'a [RunDiagnostic],
}

/// Check the proposed `document` against the destination in `options` before replacing prior reviews.
/// `root` and `config` locate the project and its active rules. `discovery` and `diagnostics` record coverage.
/// Returns unit on success or an error if the file cannot be checked or reviews would be lost.
pub(crate) fn check_save(
    root: &Path,
    options: &AnalysisOptions,
    config: &Config,
    discovery: &DiscoveryResult,
    diagnostics: &[RunDiagnostic],
    document: &BaselineData,
) -> Result<(), String> {
    let Some(path) = &options.generate_baseline else {
        return Ok(());
    };
    if options.force_baseline_overwrite {
        return Ok(());
    }
    let destination = absolutize(root, path);
    if !destination.exists() {
        return Ok(());
    }
    let redact = |error: String| {
        error.replace(
            &destination.display().to_string(),
            &path.display().to_string(),
        )
    };
    let old = load_baseline(&destination).map_err(redact)?;
    let coverage = Coverage {
        root,
        config,
        scanned: analysis::analysed_display_paths(&discovery.files),
        ignored: &discovery.ignored_paths,
        diagnostics,
    };
    let unchecked = coverage.unchecked_count(options, &destination, old, document)?;
    if unchecked > 0 {
        return Err(format!("Refusing to drop {unchecked} unchecked reviews from {}. Rerun the full scan or use --force.", path.display()));
    }
    Ok(())
}

impl Coverage<'_> {
    /// Compare the `old` reviews at `destination` with the proposed `document` under the requested `options`.
    /// Returns the unchecked count or an error when normal settings cannot be compared.
    fn unchecked_count(
        &self,
        options: &AnalysisOptions,
        destination: &Path,
        old: BaselineData,
        document: &BaselineData,
    ) -> Result<usize, String> {
        let current: BTreeMap<_, _> = document
            .occurrences
            .iter()
            .flatten()
            .map(|row| (row.identity.as_str(), row.count))
            .collect();
        let decreases: Vec<_> = old
            .occurrences
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| {
                let left = current.get(entry.identity.as_str()).copied().unwrap_or(0);
                (entry.count > left).then_some((entry, left))
            })
            .collect();
        if decreases.is_empty() {
            return Ok(0);
        }
        let overridden = options.config.is_some() || options.no_config;
        let normal = load_config(self.root, options)?;
        let usual = if overridden {
            self.normal_counts(options)?
        } else {
            BTreeMap::new()
        };
        let mut unchecked = 0;
        for (entry, left) in decreases {
            let loss = entry.count - left;
            if self.unchecked(&entry, &normal, overridden, destination) {
                unchecked += loss;
            } else if let Some(count) = usual.get(&entry.identity) {
                // Protect the part of this decrease still reported under project settings and omitted from the replacement.
                unchecked += loss.min(count.saturating_sub(left));
            }
        }
        Ok(unchecked)
    }

    /// Check whether the rule and file in `entry` were covered given the loaded `normal` config before selectors.
    /// An `overridden` config cannot retire a file by ignoring it. An external `destination` can contain parent reviews.
    /// Returns true for reviews the current run could not check.
    fn unchecked(
        &self,
        entry: &BaselineEntry,
        normal: &Config,
        overridden: bool,
        destination: &Path,
    ) -> bool {
        let (Some(path), Some(rule)) = (
            entry.path.as_deref().filter(|s| !s.is_empty()),
            entry.rule_id.as_deref().filter(|s| !s.is_empty()),
        ) else {
            return true;
        };
        let project_rule = rule == "docs.missing-readme";
        if !project_rule {
            if self.ancestor_copy(destination, path) {
                return true;
            }
            if !self.root.join(path).exists() {
                return false;
            }
        }
        let active = self.config.is_rule_enabled(rule);
        if !overridden
            && ((!active && !normal.is_rule_enabled(rule))
                || self
                    .ignored
                    .iter()
                    .any(|dir| Path::new(path).starts_with(dir)))
        {
            return false;
        }
        !active || (!project_rule && self.incomplete(path))
    }

    /// Returns whether `path` was omitted or hit the deep scan budget.
    fn incomplete(&self, path: &str) -> bool {
        !self.scanned.contains(path)
            || self.diagnostics.iter().any(|d| {
                d.diagnostic_type == "bounded-deep-scan" && d.file_path.as_deref() == Some(path)
            })
    }

    /// Returns whether an external `destination` may hold a review for `path` in a parent project up to the repository root.
    /// Unix matches device and inode, including hard links. Other platforms compare canonical paths.
    fn ancestor_copy(&self, destination: &Path, path: &str) -> bool {
        if destination
            .canonicalize()
            .is_ok_and(|file| file.starts_with(self.root))
        {
            return false;
        }
        let mut dir = self.root;
        while !dir.join(".git").exists() {
            let Some(parent) = dir.parent() else { break };
            let candidate = parent.join(path);
            if candidate.exists() && !is_same_inode(&candidate, &self.root.join(path)) {
                return true;
            }
            dir = parent;
        }
        false
    }

    /// Rescan the same targets in `options` without temporary settings or writes.
    /// Returns ordinary review counts to catch a relaxed threshold or an error if comparison failed.
    fn normal_counts(&self, options: &AnalysisOptions) -> Result<BTreeMap<String, usize>, String> {
        let plain = AnalysisOptions {
            config: None,
            no_config: false,
            baseline: None,
            no_baseline: true,
            generate_baseline: None,
            migrate_baseline: None,
            history_file: None,
            execution: ExecutionSelectors::default(),
            ..options.clone()
        };
        let config = load_config(self.root, &plain)?;
        let report =
            run_analysis_in_project(self.root, &plain, &config).map_err(|e| e.to_string())?;
        if report.diagnostics.iter().any(RunDiagnostic::is_failure) {
            return Err("Cannot compare baseline reviews with the project settings.".to_string());
        }
        Ok(counts(&report.findings))
    }
}

/// Returns occurrence counts from identities assigned to `findings` before filtering.
fn counts(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for id in findings.iter().filter_map(|f| f.baseline_identity.as_ref()) {
        *counts.entry(id.clone()).or_default() += 1;
    }
    counts
}
