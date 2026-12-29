//! Refuse to retire reviews when the new scan cannot account for them, and find the reviews in an old v3 file that can still be matched.
use super::*;
use crate::baseline_identity::compute_identity_for;

/// Diagnostic type that tells a user some v3 reviews need checking again.
const REVIEW_REQUIRED: &str = "baseline-review-required";

/// Rules that can warn on a variable, constant or type. In v3 such a warning took a number from the functions that share the name.
const VARIABLE_RULES: &[&str] = &[
    "dead-code.unused-private-item-candidate",
    "naming.identifier-shadow",
    "naming.placeholder-identifier",
    "naming.short-variable",
    "security.ssrf-candidate",
    "security.template-injection-xss",
    "security.unsafe-deserialization",
    "security.weak-crypto",
];

/// One name in one file, the group within which declarations are numbered.
type DeclaredName = (String, String);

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
    if !destination.is_file() {
        return Err(format!(
            "Cannot inspect baseline {}: not a regular file.",
            path.display()
        ));
    }
    let redact = |error: String| {
        error.replace(
            &destination.display().to_string(),
            &path.display().to_string(),
        )
    };
    let old = load_baseline(&destination, true).map_err(redact)?;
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
        let (usual, comparison_diagnostics) = if overridden {
            self.normal_counts(options)?
        } else {
            (BTreeMap::new(), Vec::new())
        };
        let mut unchecked = 0;
        for (entry, left) in decreases {
            let loss = entry.count - left;
            if self.unchecked(
                &entry,
                &normal,
                overridden,
                destination,
                &comparison_diagnostics,
            ) {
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
    /// The ordinary scan's `comparison` diagnostics may also identify a skipped rule or file.
    /// Returns true for reviews the current run could not check.
    fn unchecked(
        &self,
        entry: &BaselineEntry,
        normal: &Config,
        overridden: bool,
        destination: &Path,
        comparison: &[RunDiagnostic],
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
        if !overridden && self.retired_by_project(path, rule, active, normal) {
            return false;
        }
        !active
            || (!project_rule && !self.scanned.contains(path))
            || self
                .diagnostics
                .iter()
                .chain(comparison)
                .any(|d| skipped_review(d, path, rule))
    }

    /// Returns whether the project ignores `path` or disables `rule` in both the `active` scan and its `normal` settings.
    fn retired_by_project(&self, path: &str, rule: &str, active: bool, normal: &Config) -> bool {
        (!active && !normal.is_rule_enabled(rule))
            || self
                .ignored
                .iter()
                .any(|dir| Path::new(path).starts_with(dir))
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
    /// Returns ordinary review counts and coverage diagnostics, or an error if comparison failed.
    fn normal_counts(
        &self,
        options: &AnalysisOptions,
    ) -> Result<(BTreeMap<String, usize>, Vec<RunDiagnostic>), String> {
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
        Ok((counts(&report.findings), report.diagnostics))
    }
}

/// Returns whether `diagnostic` reports skipped coverage for the saved `rule` at `path`.
fn skipped_review(diagnostic: &RunDiagnostic, path: &str, rule: &str) -> bool {
    match diagnostic.diagnostic_type.as_str() {
        "bounded-deep-scan" => diagnostic.file_path.as_deref() == Some(path),
        "partial-context-rule-suppressed" => rule == "dead-code.unused-private-item-candidate",
        _ => false,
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

/// Split the `entries` of a `schema_version` file into reviews that can be matched and v3 reviews that may belong to another declaration.
///
/// A name is uncertain when a function has it now and a variable came before that function, either in this scan or in the saved file.
/// It is also uncertain when another function follows a trait method with that name.
/// Every other v3 name was numbered as it is today, and a v4 file has no uncertain review.
///
/// `identities` are index-aligned with `findings`, and `count_resolved` says that the scan can account for missing findings.
/// Returns the usable reviews, then the uncertain ones. Without `count_resolved`, an uncertain review that no current finding could need is in neither.
pub(super) fn separate_uncertain(
    schema_version: &str,
    entries: Vec<BaselineEntry>,
    findings: &[Finding],
    identities: &[Option<FindingIdentity>],
    count_resolved: bool,
) -> (Vec<BaselineEntry>, Vec<BaselineEntry>) {
    if schema_version != PREVIOUS_BASELINE_SCHEMA_VERSION {
        return (entries, Vec::new());
    }
    let live: BTreeMap<&str, (&Finding, &FindingIdentity)> = findings
        .iter()
        .zip(identities)
        .filter_map(|(finding, named)| {
            let named = named.as_ref()?;
            Some((named.identity.as_str(), (finding, named)))
        })
        .collect();
    let is_every_row_trusted = entries
        .iter()
        .all(|entry| reviewed_declaration(entry).is_some());
    let moved = moved_names(&entries, &live);
    let (mut usable, mut uncertain) = (Vec::new(), Vec::new());
    for entry in entries {
        let current = live.get(entry.identity.as_str());
        // Read an untrusted row's name from the finding that has its identity now.
        let declared = reviewed_declaration(&entry).or_else(|| {
            current.map(|(finding, named)| split_subject(&finding.file_path, &named.subject))
        });
        // With one unreadable row, a variable's review could be hiding anywhere, so only first declarations are safe.
        if declared.is_some_and(|(name, ordinal)| {
            !moved.contains(&name) && (is_every_row_trusted || ordinal <= 1)
        }) {
            usable.push(entry);
        } else {
            uncertain.push(entry);
        }
    }
    if !count_resolved {
        let shown = live
            .iter()
            .map(|(identity, (finding, named))| (*finding, *identity, named.subject.as_str()));
        uncertain = reviews_of(uncertain, shown);
    }
    (usable, uncertain)
}

/// Returns the `uncertain` reviews that could be about one of the `shown` findings, each given with its identity and subject.
///
/// A review's number may have changed, so its rule and name decide. A row whose descriptive fields cannot be trusted has only its identity.
fn reviews_of<'a>(
    mut uncertain: Vec<BaselineEntry>,
    shown: impl Iterator<Item = (&'a Finding, &'a str, &'a str)>,
) -> Vec<BaselineEntry> {
    let (mut identities, mut names) = (BTreeSet::new(), BTreeSet::new());
    for (finding, identity, subject) in shown {
        identities.insert(identity);
        names.insert((
            finding.rule_id.clone(),
            split_subject(&finding.file_path, subject).0,
        ));
    }
    uncertain.retain(|entry| {
        let name = reviewed_declaration(entry).map(|(name, _)| name);
        identities.contains(entry.identity.as_str())
            || entry
                .rule_id
                .clone()
                .zip(name)
                .is_some_and(|key| names.contains(&key))
    });
    uncertain
}

/// Returns the names that v3 may have numbered differently, from the saved `entries` and the `live` findings by identity.
fn moved_names(
    entries: &[BaselineEntry],
    live: &BTreeMap<&str, (&Finding, &FindingIdentity)>,
) -> BTreeSet<DeclaredName> {
    let mut highest: BTreeMap<DeclaredName, usize> = BTreeMap::new();
    let mut lowest_variable: BTreeMap<DeclaredName, usize> = BTreeMap::new();
    for entry in entries {
        let Some((name, ordinal)) = reviewed_declaration(entry) else {
            continue;
        };
        if VARIABLE_RULES.contains(&entry.rule_id.as_deref().unwrap_or_default()) {
            let lowest = lowest_variable.entry(name.clone()).or_insert(ordinal);
            *lowest = ordinal.min(*lowest);
        }
        let top = highest.entry(name).or_default();
        *top = ordinal.max(*top);
    }
    for (finding, named) in live.values() {
        if VARIABLE_RULES.contains(&finding.rule_id.as_str()) {
            let (name, ordinal) = split_subject(&finding.file_path, &named.subject);
            let top = highest.entry(name).or_default();
            *top = ordinal.max(*top);
        }
    }
    live.values()
        .filter_map(|(finding, named)| {
            let (name, _) = split_subject(&finding.file_path, &named.subject);
            // A variable saved with a function's number may have pushed up whatever has a higher number.
            let has_pushed = lowest_variable
                .get(&name)
                .is_some_and(|lowest| *lowest <= named.function_slots && highest[&name] > *lowest);
            (named.has_moved_ordinal || has_pushed).then_some(name)
        })
        .collect()
}

/// Returns the name and ordinal that the descriptive fields of `entry` give, or `None` when they do not hash to its identity.
fn reviewed_declaration(entry: &BaselineEntry) -> Option<(DeclaredName, usize)> {
    let path = entry.path.as_deref()?;
    let subject = entry.subject.as_deref()?;
    let identity = compute_identity_for(TOOL_LANGUAGE, entry.rule_id.as_deref()?, path, subject);
    (identity == entry.identity).then(|| split_subject(path, subject))
}

/// Separate a `subject` such as `process#2` into the name at `path` and its ordinal.
///
/// Returns an empty symbol and 0 for a file-level subject. Its message can contain `#`, but never a number after it.
fn split_subject(path: &str, subject: &str) -> (DeclaredName, usize) {
    let (symbol, ordinal) = subject
        .rsplit_once('#')
        .and_then(|(symbol, ordinal)| Some((symbol, ordinal.parse().ok()?)))
        .unwrap_or_default();
    ((path.to_string(), symbol.to_string()), ordinal)
}

/// Returns the one warning about the `uncertain` reviews, or `None` when there are none.
/// `anything_visible` says whether the run still shows a finding, because otherwise there is nothing for the user to review.
pub(crate) fn review_diagnostic(
    uncertain: &[BaselineEntry],
    anything_visible: bool,
) -> Option<RunDiagnostic> {
    let withheld: usize = uncertain.iter().map(|entry| entry.count).sum();
    let message = if anything_visible {
        format!("Cannot confirm declaration ownership for {withheld} Rust v3 review(s). Review affected findings or verify the original source and settings before saving v4 to a separate path.")
    } else {
        format!("{withheld} Rust v3 review(s) match no current finding. There is nothing to review, but Gruff cannot count them as resolved. Save v4 to a separate path to clear this notice.")
    };
    (withheld > 0).then(|| RunDiagnostic {
        diagnostic_type: REVIEW_REQUIRED.to_string(),
        message,
        file_path: None,
        line: None,
        invalidates_run: Some(false),
    })
}

/// Mention only the uncertain v3 reviews of findings the hook publishes. Any other would block an unrelated edit under `--fail-on-diagnostics`.
///
/// `report` is changed in place: its scan-wide notice gives way to one about its remaining findings, or to none.
/// Returns unit.
pub(crate) fn limit_review_notice(report: &mut AnalysisReport) {
    let Some(baseline) = &mut report.baseline else {
        return;
    };
    let shown = report.findings.iter().filter_map(|finding| {
        let identity = finding.baseline_identity.as_deref()?;
        Some((finding, identity, finding.baseline_subject.as_deref()?))
    });
    baseline.uncertain = reviews_of(std::mem::take(&mut baseline.uncertain), shown);
    report
        .diagnostics
        .retain(|diagnostic| diagnostic.diagnostic_type != REVIEW_REQUIRED);
    report
        .diagnostics
        .extend(review_diagnostic(&baseline.uncertain, true));
}
