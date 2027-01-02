//! Project analysis reads selected files, runs rule families, and assembles report evidence.
//!
//! A developer can scan a directory or name individual files.
//! A partial scan can also read unselected module owners to decide which helpers are test-only.

use super::*;
use crate::analysis_workers::{analyse_discovered_sources_with_artifacts, AnalysisArtifacts};
use crate::inline_suppressions::apply_all_suppressions;

/// Turn each requested input path that does not exist into a `missing-path` diagnostic for the report.
///
/// `missing_paths` holds the requested paths that discovery could not find.
/// Returns one diagnostic per entry, in input order, naming the path in its message and file; an empty slice yields an empty list.
pub(crate) fn missing_path_diagnostics(missing_paths: &[String]) -> Vec<RunDiagnostic> {
    missing_paths
        .iter()
        .map(|missing_path| RunDiagnostic {
            diagnostic_type: "missing-path".to_string(),
            message: format!("Input path does not exist: {missing_path}"),
            file_path: Some(missing_path.clone()),
            line: None,
            invalidates_run: None,
        })
        .collect()
}

/// Turn each requested directory that links outside the project into a fatal `target-error`, because the scan checks nothing behind it.
///
/// Moves those entries out of the skip records in `discovery`. Reports publish a reason for every skip, and an ignore rule did not cause this one.
/// Returns one diagnostic per link in path order, or an empty list when every requested directory stays inside the project.
fn outside_link_diagnostics(discovery: &mut DiscoveryResult) -> Vec<RunDiagnostic> {
    let (outside, ignored): (Vec<_>, Vec<_>) = std::mem::take(&mut discovery.ignored_path_details)
        .into_iter()
        .partition(|detail| {
            detail.pattern.as_deref() == Some(crate::discovery::OUTSIDE_DIRECTORY_LINK)
        });
    discovery.ignored_path_details = ignored;
    discovery
        .ignored_paths
        .retain(|path| !outside.iter().any(|detail| detail.path == *path));
    outside
        .into_iter()
        .map(|detail| RunDiagnostic {
            diagnostic_type: "target-error".to_string(),
            message: format!(
                "{} links to a directory outside the project; pass its real path",
                detail.path
            ),
            file_path: Some(detail.path),
            line: None,
            invalidates_run: Some(true),
        })
        .collect()
}

/// Warn about each Security or SensitiveData built-in rule set to `excludeFromScore: true`, so the score exclusion stays visible.
/// Config rejects this option on custom rules. Built-in warnings follow rule ID order so report diffs stay useful.
///
/// `config` supplies the per-rule settings to inspect.
/// Returns one `excluded-security-rule-from-score` diagnostic per such rule, sorted by rule id; with none configured the list is empty.
fn excluded_security_rule_diagnostics(config: &Config) -> Vec<RunDiagnostic> {
    let mut ids = collect_excluded_security_rule_ids(config);
    ids.sort_by_key(|(rule_id, _)| *rule_id);
    ids.into_iter()
        .map(|(rule_id, pillar)| excluded_security_rule_diagnostic(rule_id, pillar))
        .collect()
}

/// Find the built-in Security and SensitiveData rules whose settings set `excludeFromScore` to true.
///
/// `config` supplies the per-rule settings; a rule id the built-in registry does not know is skipped.
/// Returns each matching rule id with its pillar, unsorted; no match yields an empty list.
fn collect_excluded_security_rule_ids(config: &Config) -> Vec<(&str, Pillar)> {
    let registry = rules::builtin_registry();
    config
        .rule_settings
        .iter()
        .filter(|(_, setting)| setting.exclude_from_score == Some(true))
        .filter_map(|(rule_id, _)| {
            let definition = registry.get(rule_id)?;
            matches!(definition.pillar, Pillar::Security | Pillar::SensitiveData)
                .then_some((rule_id.as_str(), definition.pillar))
        })
        .collect()
}

/// Build the warning that one score-excluded Security or SensitiveData rule still reports findings but no longer affects the composite score.
///
/// `rule_id` is the rule named in the message and `pillar` is its pillar, printed in debug form beside it.
/// Returns an `excluded-security-rule-from-score` diagnostic with no file, no line and no run-invalidation flag.
fn excluded_security_rule_diagnostic(rule_id: &str, pillar: Pillar) -> RunDiagnostic {
    RunDiagnostic {
        diagnostic_type: "excluded-security-rule-from-score".to_string(),
        message: format!(
            "Rule `{rule_id}` ({pillar:?} pillar) is configured with `excludeFromScore: true`; its findings still surface but no longer affect the composite score."
        ),
        file_path: None,
        line: None,
        invalidates_run: None,
    }
}

/// Order findings deterministically for the report and drop repeats that share a fingerprint.
///
/// `findings` is sorted in place by file path, line (a missing line sorts as 0), rule id and message.
/// Consecutive entries with equal fingerprints then collapse to the first; equal fingerprints the sort leaves apart both stay.
/// Returns unit.
pub(crate) fn sort_and_dedupe_findings(findings: &mut Vec<Finding>) {
    findings.sort_by(|left, right| {
        (
            left.file_path.as_str(),
            left.line.unwrap_or_default(),
            left.rule_id.as_str(),
            left.message.as_str(),
        )
            .cmp(&(
                right.file_path.as_str(),
                right.line.unwrap_or_default(),
                right.rule_id.as_str(),
                right.message.as_str(),
            ))
    });
    findings.dedup_by(|left, right| left.fingerprint == right.fingerprint);
}

/// The one rule the family's built-in lockfile skip covers; every other sensitive-data rule still reads a lockfile.
const BUILT_IN_LOCKFILE_RULE: &str = "sensitive-data.high-entropy-string";

/// The rationale every port publishes on a built-in lockfile audit row.
const BUILT_IN_LOCKFILE_REASON: &str = "Lockfile digests are published integrity hashes, so the entropy rule skips package-manager lockfiles by name.";

/// The ratified package-manager lockfile names, matched by exact base name at any depth.
const BUILT_IN_LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "Cargo.lock",
    "go.sum",
    "uv.lock",
    "poetry.lock",
];

/// Remove the findings both suppression channels claim and count every configured entry.
/// The returned summaries carry `exclude` rows first, then `sensitiveExclusions` rows, then built-in rows.
///
/// `findings` holds the findings to filter, and each one goes to the first channel that claims it, in the row order above.
/// `exclusions` and `sensitive_exclusions` are the configured `exclude` and `sensitiveExclusions` entries.
/// Returns the kept findings, the audit rows with their counts, and each suppressed finding paired with the row that claimed it.
pub(crate) fn apply_report_exclusions(
    findings: Vec<Finding>,
    exclusions: &[ExclusionRule],
    sensitive_exclusions: &[SensitiveExclusionRule],
) -> (
    Vec<Finding>,
    Vec<SuppressionSummary>,
    Vec<SuppressedFinding>,
) {
    // The built-in lockfile skip runs whether or not the user configured anything, so there is no early return.
    let mut summaries = initial_suppression_summaries(exclusions);
    let exclude_rows = summaries.len();
    summaries.extend(initial_sensitive_suppression_summaries(
        sensitive_exclusions,
    ));
    let (kept, mut suppressed) =
        partition_excluded_findings(findings, exclusions, &mut summaries[..exclude_rows]);
    let (kept, sensitive_suppressed) =
        partition_sensitive_findings(kept, sensitive_exclusions, &mut summaries[exclude_rows..]);
    suppressed.extend(sensitive_suppressed);
    // A configured entry claims its findings first, so its count stays what the user wrote it for.
    let (kept, lockfile_suppressed) = partition_built_in_lockfile_findings(kept, &mut summaries);
    suppressed.extend(lockfile_suppressed);
    // The lockfile skip runs first, so `tests/Cargo.lock` gets one audit row, not two.
    let (kept, test_path_suppressed) = partition_built_in_test_path_findings(kept, &mut summaries);
    suppressed.extend(test_path_suppressed);
    (kept, summaries, suppressed)
}

/// Remove the entropy rule's findings from package-manager lockfiles and append one audit row per lockfile that
/// had any, after the configured rows.
///
/// A lockfile has legitimate integrity hashes, so its high-entropy findings are counted and suppressed under `FAMILY-CONTRACT.md` section 13a.
/// A file with no such finding gets no audit row. More specific sensitive-data rules can still report on that file.
///
/// `findings` holds the findings still to filter; `summaries` gains one row per lockfile in path order, indexed from 0.
/// Returns the kept findings and each skipped finding paired with its lockfile's row; with nothing skipped, `summaries` is unchanged.
fn partition_built_in_lockfile_findings(
    findings: Vec<Finding>,
    summaries: &mut Vec<SuppressionSummary>,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut kept = Vec::with_capacity(findings.len());
    let mut skipped: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    for finding in findings {
        if finding.rule_id == BUILT_IN_LOCKFILE_RULE && is_built_in_lockfile(&finding.file_path) {
            skipped
                .entry(finding.file_path.clone())
                .or_default()
                .push(finding);
            continue;
        }
        kept.push(finding);
    }
    let mut suppressed = Vec::new();
    // Built-in rows are numbered among themselves, so the index means the same thing in every port however many
    // entries the user configured, and it keeps this port's section-local numbering. `source` is what tells a
    // consumer which channel a row came from.
    for (built_in_index, (lockfile, lockfile_findings)) in skipped.into_iter().enumerate() {
        let summary = SuppressionSummary {
            index: built_in_index,
            rule: BUILT_IN_LOCKFILE_RULE.to_string(),
            paths: vec![lockfile],
            message_contains: None,
            symbol: None,
            reason: BUILT_IN_LOCKFILE_REASON.to_string(),
            suppressed: lockfile_findings.len(),
            source: Some("built-in"),
            config_key: "builtInLockfile",
        };
        for finding in lockfile_findings {
            suppressed.push(SuppressedFinding {
                finding,
                suppression: summary.clone(),
            });
        }
        summaries.push(summary);
    }
    (kept, suppressed)
}

/// Decide whether a path's base name is one of the ratified package-manager lockfiles.
///
/// `file_path` is a finding's path; backslashes count as separators and the base name must match exactly, including case.
/// Returns true when the base name is on the lockfile list, at any depth, and false otherwise.
fn is_built_in_lockfile(file_path: &str) -> bool {
    let normalized = file_path.replace('\\', "/");
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    BUILT_IN_LOCKFILE_NAMES.contains(&file_name)
}

/// Reasons on each `builtInTestPath[...]` audit row, indexed by `usize::from(security)`: the sensitive-data reason at 0
/// and the security reason at 1, which says a test calls insecure APIs on purpose. Every port publishes these exact
/// words (FAMILY-CONTRACT.md section 13a), so reordering the array swaps the reason on every row.
const BUILT_IN_TEST_PATH_REASONS: [&str; 2] = [
    "Test, fixture and example files hold sample credentials, so sensitive-data rules skip them by path.",
    "Test, fixture and example files exercise insecure calls on purpose, so security rules skip them by path.",
];

/// The one sensitive-data rule that still reads test paths, because finding realistic personal data in fixtures is its job.
const BUILT_IN_TEST_PATH_EXEMPT_RULE: &str = "sensitive-data.pii-test-fixture";

/// Directory names, compared case-insensitively, that make a path test code, e.g. `tests/` or `Fixtures/`.
const BUILT_IN_TEST_PATH_DIRECTORIES: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "spec",
    "testdata",
    "fixtures",
    "examples",
];

/// Matches a whole base name that marks a test file in any family language, e.g. `keys_test.go` or `login.spec.ts`.
const BUILT_IN_TEST_FILE_NAME_PATTERN: &str = r"^(?:.*_test\.go|test_.*\.py|.*_test\.py|.*Test\.php|.*\.(?:test|spec)\.(?:js|jsx|ts|tsx|mjs|cjs|mts|cts))$";

static BUILT_IN_TEST_FILE_NAME_REGEX: OnceLock<Regex> = OnceLock::new();

/// Hide sensitive-data and security findings in test, fixture and example files, and publish one audit row per hidden file and rule.
///
/// A user scanning a project with sample keys or a deliberate `Command::new("sh")` in `tests/fixtures/` sees
/// `builtInTestPath[...]` rows instead of findings. The skip is never silent, and the fixture-PII rule keeps reading
/// these files (FAMILY-CONTRACT.md section 13a).
///
/// `findings` holds the findings still to filter; `summaries` gains one row per file and rule, indexed after the built-in rows it already holds.
/// Here sensitive-data means a rule id starting `sensitive-data.` and security means the Security pillar; fixture-PII stays exempt.
/// Returns the kept findings and each skipped finding paired with its row; with nothing skipped, `summaries` is unchanged.
fn partition_built_in_test_path_findings(
    findings: Vec<Finding>,
    summaries: &mut Vec<SuppressionSummary>,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let (kept, skipped_by_file_and_rule) = split_test_path_findings(findings);
    // Built-in rows are numbered among themselves, so the first test-path row follows the last lockfile row.
    let first_index = summaries
        .iter()
        .filter(|summary| summary.source.is_some())
        .count();
    let mut suppressed = Vec::new();
    // One row per file and rule, which text output shows as `builtInTestPath[tests/keys.rs] sensitive-data.aws-access-key: 2`.
    for (offset, ((file_path, rule_id), skipped_findings)) in
        skipped_by_file_and_rule.into_iter().enumerate()
    {
        let security = skipped_findings
            .iter()
            .any(|item| matches!(item.pillar, Pillar::Security));
        let summary = SuppressionSummary {
            index: first_index + offset,
            rule: rule_id,
            paths: vec![file_path],
            message_contains: None,
            symbol: None,
            reason: BUILT_IN_TEST_PATH_REASONS[usize::from(security)].to_string(),
            suppressed: skipped_findings.len(),
            source: Some("built-in"),
            config_key: "builtInTestPath",
        };
        for finding in skipped_findings {
            suppressed.push(SuppressedFinding {
                finding,
                suppression: summary.clone(),
            });
        }
        summaries.push(summary);
    }
    (kept, suppressed)
}

/// Sensitive-data and security findings in test code, grouped by (path, rule); a BTreeMap orders the keys by UTF-8 bytes, as every port does.
type TestPathFindingsByFileAndRule = BTreeMap<(String, String), Vec<Finding>>;

/// Split findings into the ones the report keeps and the skipped findings in test code, grouped by file and rule.
///
/// A finding in `findings` is skipped on a test path when it is Security-pillar or its rule id starts `sensitive-data.`, except fixture-PII.
/// Returns the kept findings in input order and the skipped ones keyed by path and rule in byte order; either side may be empty.
fn split_test_path_findings(
    findings: Vec<Finding>,
) -> (Vec<Finding>, TestPathFindingsByFileAndRule) {
    let mut kept = Vec::with_capacity(findings.len());
    let mut skipped_by_file_and_rule = TestPathFindingsByFileAndRule::new();
    // Each finding either stays in the report or is folded into its file's audit row.
    for finding in findings {
        // Every security-pillar finding, `dependency.git-source` included, and every sensitive-data finding but the
        // fixture-PII rule's is skipped in test code.
        let skipped_rule = (matches!(finding.pillar, Pillar::Security)
            && !finding.rule_id.starts_with("custom."))
            || (finding.rule_id.starts_with("sensitive-data.")
                && finding.rule_id != BUILT_IN_TEST_PATH_EXEMPT_RULE);
        if skipped_rule && is_built_in_test_path(&finding.file_path) {
            skipped_by_file_and_rule
                .entry((finding.file_path.clone(), finding.rule_id.clone()))
                .or_default()
                .push(finding);
            continue;
        }
        kept.push(finding);
    }
    (kept, skipped_by_file_and_rule)
}

/// Decide whether a finding's file is test, fixture or example code, e.g. `tests/fixtures/keys.json` or `keys_test.go`.
///
/// `file_path` is the finding's path, with backslashes read as separators; any listed directory name, in any letter case, marks test code.
/// Returns true for such a directory on the path or a base name matching the family test-file pattern, and false otherwise.
pub(crate) fn is_built_in_test_path(file_path: &str) -> bool {
    let normalized = file_path.replace('\\', "/");
    let mut segments: Vec<&str> = normalized.split('/').collect();
    let file_name = segments.pop().unwrap_or_default();
    // Any directory on the path, compared case-insensitively, or the file name alone can mark test code.
    segments.iter().any(|directory| {
        BUILT_IN_TEST_PATH_DIRECTORIES.contains(&directory.to_ascii_lowercase().as_str())
    }) || static_regex(
        &BUILT_IN_TEST_FILE_NAME_REGEX,
        BUILT_IN_TEST_FILE_NAME_PATTERN,
    )
    .is_match(file_name)
}

/// Build the zero-count audit row for each configured `exclude` entry before any finding is matched.
///
/// `exclusions` holds the configured entries; each row copies an entry's selector, paths, message filter and reason, indexed by its position.
/// Returns one row per entry in order, with no symbol, no source and the `exclude` config key; no entries yield an empty list.
fn initial_suppression_summaries(exclusions: &[ExclusionRule]) -> Vec<SuppressionSummary> {
    exclusions
        .iter()
        .enumerate()
        .map(|(index, exclusion)| SuppressionSummary {
            index,
            rule: exclusion.selector.clone(),
            paths: exclusion.paths.clone(),
            message_contains: exclusion.message_contains.clone(),
            // Ordinary exclusions have no symbol scope, so this stays null in every report.
            symbol: None,
            reason: exclusion.reason.clone(),
            suppressed: 0,
            // A configured row names no source; only the built-in lockfile skip does.
            source: None,
            config_key: "exclude",
        })
        .collect()
}

/// Publish one audit row per sensitive exclusion, including entries that match nothing.
/// A zero count is a valid result, so a fixed fixture never breaks the user's build.
///
/// `sensitive_exclusions` holds the configured `sensitiveExclusions` entries; each row takes an entry's rule, single path, symbol and reason.
/// Returns one zero-count row per entry, indexed by position, with no source and no message filter; no entries yield an empty list.
fn initial_sensitive_suppression_summaries(
    sensitive_exclusions: &[SensitiveExclusionRule],
) -> Vec<SuppressionSummary> {
    sensitive_exclusions
        .iter()
        .enumerate()
        .map(|(index, exclusion)| SuppressionSummary {
            index,
            rule: exclusion.rule_id.clone(),
            paths: vec![exclusion.path.clone()],
            // This section accepts no message matcher, so no row can describe a matched value.
            message_contains: None,
            symbol: exclusion.symbol.clone(),
            reason: exclusion.reason.clone(),
            suppressed: 0,
            // A configured row names no source; only the built-in lockfile skip does.
            source: None,
            config_key: "sensitiveExclusions",
        })
        .collect()
}

/// Remove the findings a configured `exclude` entry claims and count each entry's matches in its audit row.
///
/// `findings` holds the findings to filter and `exclusions` the configured entries; a finding goes to the first entry that matches it.
/// `summaries` holds the entries' rows in the same order, and each match raises that row's `suppressed` count.
/// A match on an entry with no row in `summaries` panics on the index.
///
/// Returns the unmatched findings and each matched finding paired with a copy of its row, whose count is the running total at that match.
fn partition_excluded_findings(
    findings: Vec<Finding>,
    exclusions: &[ExclusionRule],
    summaries: &mut [SuppressionSummary],
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut kept = Vec::with_capacity(findings.len());
    let mut suppressed = Vec::new();
    let path_matchers: Vec<Vec<PathMatcher>> = exclusions
        .iter()
        .map(|exclusion| compile_path_matchers(&exclusion.paths))
        .collect();
    for finding in findings {
        match exclusions
            .iter()
            .enumerate()
            .position(|(index, exclusion)| {
                exclusion_matches_finding_with_paths(exclusion, &path_matchers[index], &finding)
            }) {
            Some(index) => {
                summaries[index].suppressed += 1;
                suppressed.push(SuppressedFinding {
                    finding,
                    suppression: summaries[index].clone(),
                });
            }
            None => kept.push(finding),
        }
    }
    (kept, suppressed)
}

/// Decide whether one configured `exclude` entry covers one finding.
///
/// `exclusion` supplies the rule ids and optional message substring, and `path_matchers` its compiled path patterns.
/// `finding` is the finding under test, compared in normalised report form; sensitive-data findings are never matched here.
/// Returns true when `finding` is non-sensitive and matches the rule id, path filter (if any), and message substring (if set).
fn exclusion_matches_finding_with_paths(
    exclusion: &ExclusionRule,
    path_matchers: &[PathMatcher],
    finding: &Finding,
) -> bool {
    // Keep sensitive-data findings exclusively in `sensitiveExclusions`, even if a caller builds `Config` without the loader.
    if matches!(finding.pillar, Pillar::SensitiveData)
        || finding.rule_id.starts_with("sensitive-data.")
    {
        return false;
    }
    if !exclusion.rule_ids.contains(&finding.rule_id) {
        return false;
    }
    if !path_matchers.is_empty() {
        let file_path = normalize_report_path(&finding.file_path);
        if !path_matchers
            .iter()
            .any(|matcher| matcher.matches(&file_path))
        {
            return false;
        }
    }
    exclusion
        .message_contains
        .as_ref()
        .is_none_or(|message| finding.message.contains(message))
}

/// Remove the sensitive-data findings inside a declared exclusion scope and count each entry.
/// Findings outside every declared scope pass through untouched.
///
/// `findings` holds the findings to filter and `sensitive_exclusions` the declared scopes; a finding goes to the first scope that matches it.
/// `summaries` holds the scopes' rows in the same order; each match raises its row's `suppressed` count, and a match with no row panics.
/// Returns the unmatched findings and each matched finding paired with a copy of its row, whose count is the running total at that match.
fn partition_sensitive_findings(
    findings: Vec<Finding>,
    sensitive_exclusions: &[SensitiveExclusionRule],
    summaries: &mut [SuppressionSummary],
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut kept = Vec::with_capacity(findings.len());
    let mut suppressed = Vec::new();
    for finding in findings {
        match sensitive_exclusions
            .iter()
            .position(|exclusion| sensitive_exclusion_matches_finding(exclusion, &finding))
        {
            Some(index) => {
                summaries[index].suppressed += 1;
                suppressed.push(SuppressedFinding {
                    finding,
                    suppression: summaries[index].clone(),
                });
            }
            None => kept.push(finding),
        }
    }
    (kept, suppressed)
}

/// Decide whether one finding falls inside one declared sensitive exclusion scope.
/// Every comparison is exact: no glob, prefix, message, or value matching participates.
///
/// `exclusion` gives the scope's rule id, report path and optional symbol, and `finding` is the finding under test.
/// Returns true when the rule ids are equal, the finding's normalised path equals the scope's path, and the symbol matches if one is named.
fn sensitive_exclusion_matches_finding(
    exclusion: &SensitiveExclusionRule,
    finding: &Finding,
) -> bool {
    if exclusion.rule_id != finding.rule_id {
        return false;
    }
    // The normalised display path is compared so the caller's working directory cannot change the result.
    if exclusion.path != normalize_report_path(&finding.file_path) {
        return false;
    }
    exclusion
        .symbol
        .as_deref()
        .is_none_or(|symbol| finding.symbol.as_deref() == Some(symbol))
}

/// Stack size given to each thread that parses or analyses Rust.
/// syn's parser and the rule visitors recurse once per nesting level.
/// A main thread has 8 MiB on Linux and 1 MiB on Windows by default, and syn overflows 1 MiB at about 150 nested generics.
pub(crate) const ANALYSIS_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Analyse the selected sources under a project root and assemble the report, recording history when the options ask for it.
/// Analysis runs on a thread with a 64 MiB stack, room for deeply nested Rust; a panic there is re-raised on the calling thread.
/// When that thread cannot start, analysis runs on the calling thread instead.
///
/// `project_root` is where discovery and diff resolution start, and `config` supplies the rule settings.
/// `options` carries the requested paths, diff selection, baseline settings, output format and optional history file.
/// Returns the report, whose diagnostics include missing paths and score-excluded security rules; Err holds a diff or baseline failure.
pub(crate) fn run_analysis_in_project(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
) -> Result<AnalysisReport, RunFailure> {
    std::thread::scope(|scope| {
        let analysis = std::thread::Builder::new()
            .name("gruff-analysis".to_string())
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, || analyse_in_project(project_root, options, config));
        match analysis {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(_) => analyse_in_project(project_root, options, config),
        }
    })
}

/// Check native names before normalized display paths can merge distinct POSIX files.
///
/// `project_root` anchors each source in `files`. Returns unit on success or an error for unrepresentable paths.
fn validate_source_paths(project_root: &Path, files: &[SourceFile]) -> Result<(), RunFailure> {
    if files.iter().any(|file| {
        let relative = file
            .absolute_path
            .strip_prefix(project_root)
            .unwrap_or(&file.absolute_path);
        !relative
            .to_str()
            .is_some_and(|path| cfg!(windows) || !path.contains('\\'))
            || !crate::diff::is_relative_scan_path(&file.display_path)
    }) {
        return Err(RunFailure::ReportPath(
            "a source path is not portable. Rename it or exclude it from the scan".into(),
        ));
    }
    Ok(())
}

/// Run discovery, diff selection, rules and report assembly for `run_analysis_in_project` on the current thread.
///
/// `project_root`, `options` and `config` are passed through unchanged from `run_analysis_in_project`.
/// Returns the report, or Err with a diff, baseline or report-path failure.
fn analyse_in_project(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
) -> Result<AnalysisReport, RunFailure> {
    let mut discovery = discover_sources(project_root, options, config);
    let mut diagnostics = missing_path_diagnostics(&discovery.missing_paths);
    diagnostics.extend(outside_link_diagnostics(&mut discovery));
    let diff_filter = resolve_diff_filter(project_root, options, &discovery.files)
        .map_err(RunFailure::ChangedRegion)?;
    let pre_diff_rust_paths = rust_display_paths(&discovery.files);
    // A scan of the project root has already walked everything the project's own Rust files are chosen from.
    let walked_files = scans_project_root(options).then(|| discovery.files.clone());
    apply_diff_file_selection(&mut discovery, diff_filter.as_ref());
    validate_source_paths(project_root, &discovery.files)?;
    if diff_filter.is_none() || !discovery.files.is_empty() {
        diagnostics.extend(excluded_security_rule_diagnostics(config));
    }
    let project_files = match walked_files {
        Some(files) => project_rust_universe(files),
        None => discover_project_rust_universe(project_root, options, config),
    };
    let coverage = project_coverage(
        &project_files,
        &discovery,
        &pre_diff_rust_paths,
        diff_filter.as_ref(),
    );
    discovery.module_context = project_files
        .into_iter()
        .filter(|file| !coverage.analysed_rust_files.contains(&file.display_path))
        .collect();
    let inputs = collect_report_inputs(
        project_root,
        options,
        config,
        discovery,
        diagnostics,
        coverage,
        diff_filter.as_ref(),
    )
    .map_err(RunFailure::Baseline)?;
    let mut report = build_report(project_root, options, config, inputs);
    if matches!(options.format, OutputFormat::Json) {
        machine_contract::omit_unnameable_paths(&mut report);
        machine_contract::validate_required_paths(&report).map_err(RunFailure::ReportPath)?;
    }
    record_history_if_requested(project_root, options, config, &mut report);
    Ok(report)
}

/// Append the gate's diagnostic to the report, or a `gate-config-error` diagnostic when the gate's scope precondition fails.
///
/// `report` is the finished report whose diagnostics gain one entry, and `gate` is the configured gate; None leaves the report unchanged.
/// Returns unit.
pub(crate) fn apply_gate_diagnostic(report: &mut AnalysisReport, gate: Option<&Gate>) {
    let Some(gate) = gate else {
        return;
    };
    let diagnostic = match gate.scope_precondition_error(report) {
        Some(message) => RunDiagnostic {
            diagnostic_type: "gate-config-error".to_string(),
            message,
            file_path: None,
            line: None,
            invalidates_run: None,
        },
        None => gate.diagnostic(report),
    };
    report.diagnostics.push(diagnostic);
}

/// Gather the inputs for `build_report` from `discovery` and its Rust file `coverage` under `project_root`.
/// Apply a whole-file `diff_filter` before suppressions and baseline matching, or a hunk or symbol filter afterwards.
///
/// `config` supplies the rule and suppression settings. `options` selects the baseline and diff behaviour.
/// Returns the inputs with source, project and baseline collision notices added to `diagnostics`, or an error if baseline resolution fails.
fn collect_report_inputs(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
    discovery: DiscoveryResult,
    mut diagnostics: Vec<RunDiagnostic>,
    coverage: ProjectCoverage,
    diff_filter: Option<&ResolvedDiffFilter>,
) -> Result<ReportInputs, String> {
    let analysed_paths = analysed_display_paths(&discovery.files);
    let whole_project = discovery.complete_root && !coverage.is_partial();
    let mut scan = analysed_findings(project_root, config, &discovery, coverage, &mut diagnostics);
    restrict_file_findings(&mut scan.findings, diff_filter, &analysed_paths);
    let lint_scopes = &scan.lint_scopes_by_file;
    // Apply configured, built-in, and inline suppressions before baseline matching or generation.
    // This keeps explicit exclusions ahead of baseline states and out of newly generated baselines (`baseline.v3.json`).
    let (findings, summaries, suppressed_findings) =
        apply_all_suppressions(scan.findings, config, project_root, lint_scopes);
    let all_findings = findings.clone();
    let mut inputs = ReportInputs {
        discovery,
        diagnostics,
        all_findings,
        findings,
        baseline_report: None,
        suppressions: report_suppressions(summaries, suppressed_findings),
        per_rule_deltas: None,
        suppressed_count: None,
        all_findings_summary: None,
        machine_diff: machine_diff_context(options, diff_filter),
    };
    resolve_run_baseline(
        project_root,
        options,
        config,
        &mut inputs,
        &scan.function_blocks_by_file,
        whole_project,
    )?;
    Ok(apply_changed_region_to_inputs(
        project_root,
        options,
        config,
        inputs,
        diff_filter,
        &analysed_paths,
        &scan.function_blocks_by_file,
    ))
}

/// Project rules can also inspect unchanged files such as the manifest and lockfile.
/// When `diff_filter` selects whole files, keep only `findings` from `analysed_paths` before suppression and counting.
/// Returns unit.
fn restrict_file_findings(
    findings: &mut Vec<Finding>,
    diff_filter: Option<&ResolvedDiffFilter>,
    analysed_paths: &BTreeSet<String>,
) {
    if diff_filter.is_some_and(|filter| filter.files_only) {
        findings.retain(|finding| analysed_paths.contains(&finding.file_path));
    }
}

/// Run the rules over the discovered sources and hand back the named findings, the parsed functions and the lint scopes.
///
/// `project_root`, `config` and `discovery` give the root, rule settings and selected files; `coverage` says which Rust files the scan covered.
/// `diagnostics` gains every source-read, parse and project-context diagnostic.
/// Returns the sorted, deduplicated and named findings, with the parsed functions and the lint scopes keyed by display path.
fn analysed_findings(
    project_root: &Path,
    config: &Config,
    discovery: &DiscoveryResult,
    coverage: ProjectCoverage,
    diagnostics: &mut Vec<RunDiagnostic>,
) -> AnalysisArtifacts {
    let mut artifacts = analyse_discovered_sources_with_artifacts(
        project_root,
        discovery,
        config,
        coverage,
        // Every run keeps the parsed functions: the baseline identity names a finding by the function it sits
        // on and counts every same-named function, which an empty map would reduce to ranking findings by line.
        true,
        diagnostics,
    );
    sort_and_dedupe_findings(&mut artifacts.findings);
    // Assign identities before filtering so suppressing one occurrence cannot renumber its siblings in the baseline or SARIF.
    name_findings(&mut artifacts.findings, &artifacts.function_blocks_by_file);
    artifacts
}

/// Attach each ordinary finding's durable identity, which SARIF publishes as its code-scanning fingerprint.
///
/// A sensitive finding is left unnamed, because it has no durable identity at all.
/// A finding this run cannot name keeps `None` and is published without a fingerprint rather than with a guessed one.
///
/// `findings` is updated in place: each one's baseline identity and subject are set together, or both cleared when it cannot be named.
/// `blocks_by_file` holds each file's parsed functions, which supply declaration positions and same-named function lines.
/// If the identities cannot be computed, every finding is left as it was.
/// Returns unit.
fn name_findings(findings: &mut [Finding], blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>) {
    let parts = crate::analysis_workers::whole_file_parts(findings);
    // Identities count namesakes within one file, so parts that hold whole files can be named apart.
    let (identities, _, ()) = crate::analysis_workers::run_two_phases(
        parts.len(),
        crate::analysis_workers::analysis_worker_count(parts.len()),
        |index| {
            let part = &findings[parts[index].clone()];
            let declaration_position = declaration_position_from_blocks(
                blocks_by_file,
                part.iter()
                    .map(|finding| finding.file_path.as_str())
                    .collect(),
            );
            let same_named = same_named_lines_from_blocks(blocks_by_file);
            let named =
                finding_identities_with_inventory(part, &declaration_position, Some(&same_named));
            (None::<()>, named)
        },
        |_| ((), || ()),
        |(), ()| (),
    );
    let Ok(identities) = identities.into_iter().collect::<Result<Vec<_>, _>>() else {
        return;
    };
    for (finding, named) in findings.iter_mut().zip(identities.into_iter().flatten()) {
        // The subject travels beside the identity so a consumer can recompute the identity from the payload alone.
        finding.function_slots = named.as_ref().map_or(0, |named| named.function_slots);
        finding.has_moved_ordinal = named.as_ref().is_some_and(|named| named.has_moved_ordinal);
        (finding.baseline_identity, finding.baseline_subject) =
            named.map(|named| (named.identity, named.subject)).unzip();
    }
}

/// Pack the suppression audit rows and the suppressed findings into the report's suppression section.
///
/// `summaries` holds the audit rows and `suppressed_findings` each suppressed finding with the row that claimed it.
/// Returns both lists unchanged inside one `ReportSuppressions`.
fn report_suppressions(
    summaries: Vec<SuppressionSummary>,
    suppressed_findings: Vec<SuppressedFinding>,
) -> ReportSuppressions {
    ReportSuppressions {
        summaries,
        suppressed_findings,
    }
}

/// Returns `inputs` unchanged for a missing or whole-file `diff_filter`. Otherwise returns filtered findings, suppressions and counts.
/// Rebuild the report with `project_root`, `options` and `config`, retaining discovery and baseline metadata.
/// Use `analysed_paths` to identify unscanned files and `function_blocks_by_file` to match findings in symbol scope.
fn apply_changed_region_to_inputs(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
    mut inputs: ReportInputs,
    diff_filter: Option<&ResolvedDiffFilter>,
    analysed_paths: &BTreeSet<String>,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
) -> ReportInputs {
    let Some(diff_filter) = diff_filter.filter(|filter| !filter.files_only) else {
        return inputs;
    };
    if let Some(machine_diff) = &mut inputs.machine_diff {
        // The filter below drops these when the patch also edits other lines, so set them aside for the hook first.
        machine_diff.introduced_findings =
            introduced_file_findings(&inputs.findings, &diff_filter.patch);
    }
    let discovery = inputs.discovery.clone();
    let baseline_report = inputs.baseline_report.clone();
    let all_findings = inputs.all_findings.clone();
    let report = build_report(project_root, options, config, inputs);
    let report = apply_changed_region_filter(
        report,
        &diff_filter.patch,
        analysed_paths,
        config,
        function_blocks_by_file,
        diff_filter.scope,
    );
    let all_findings_summary =
        changed_scope_all_summary(&all_findings, diff_filter, function_blocks_by_file);
    ReportInputs {
        discovery,
        all_findings_summary: Some(all_findings_summary),
        diagnostics: report.diagnostics,
        findings: report.findings,
        baseline_report,
        suppressions: ReportSuppressions {
            summaries: report.suppressions,
            suppressed_findings: report.suppressed_findings,
        },
        per_rule_deltas: report.per_rule_deltas,
        suppressed_count: report.suppressed_count,
        all_findings,
        machine_diff: report.machine_context.diff,
    }
}

/// Returns the whole-file `findings` on files that `patch` adds, renames or copies, in their original order.
fn introduced_file_findings(findings: &[Finding], patch: &DiffPatchLineMap) -> Vec<Finding> {
    let is_introduced = |row: &&Finding| {
        let path = normalize_report_path(&row.file_path);
        row.scope == FindingScope::File && patch.introduced_files.contains(&path)
    };
    findings.iter().filter(is_introduced).cloned().collect()
}

/// Describe the diff that narrowed this run for the report's machine context.
///
/// `options` supplies the requested diff selection and `diff_filter` the resolved filter whose patch lists the changed files.
/// Returns the diff mode and the changed files, or None when either the filter or the selection is absent.
/// Patch sources use `stdin`, `patch` or `changed-ranges`. Git comparisons retain the requested mode or ref even after the hook resolves a commit.
fn machine_diff_context(
    options: &AnalysisOptions,
    diff_filter: Option<&ResolvedDiffFilter>,
) -> Option<MachineDiffContext> {
    let filter = diff_filter?;
    let selection = options.diff.as_ref()?;
    let mode = match selection {
        DiffSelection::Patch { path, .. } if path == Path::new("-") => "stdin".to_string(),
        DiffSelection::Patch { .. } => "patch".to_string(),
        DiffSelection::Git { mode, .. }
        | DiffSelection::GitFiles { mode, .. }
        | DiffSelection::PriorFiles { mode, .. } => mode.clone(),
        DiffSelection::ExplicitRanges { .. } => "changed-ranges".to_string(),
    };
    Some(MachineDiffContext {
        mode,
        changed_files: filter.patch.changed_files().into_iter().collect(),
        introduced_findings: Vec::new(),
    })
}

/// Returns the counts for `gate.scope: all` within the changed region, including findings matched by the baseline.
/// `all_findings` contains the findings left after suppressions. `diff_filter` supplies the patch and scope.
/// `function_blocks_by_file` supplies the parsed functions for symbol matching.
fn changed_scope_all_summary(
    all_findings: &[Finding],
    diff_filter: &ResolvedDiffFilter,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
) -> Summary {
    summarize_changed_findings(
        all_findings,
        &diff_filter.patch,
        function_blocks_by_file,
        diff_filter.scope,
    )
}

/// Apply or save reviews for `inputs`, preserving the pre-baseline summary for gates.
/// `project_root`, `options` and `config` identify the destination and which rules were active.
/// `function_blocks_by_file` supplies declaration positions. Only a complete `whole_project` scan can resolve reviews.
/// Returns unit on success or an error if the baseline cannot be checked, applied or saved.
fn resolve_run_baseline(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
    inputs: &mut ReportInputs,
    function_blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
    whole_project: bool,
) -> Result<(), String> {
    let findings = &mut inputs.findings;
    let diagnostics = &mut inputs.diagnostics;
    if options.generate_baseline.is_some() && diagnostics.iter().any(RunDiagnostic::is_failure) {
        inputs.all_findings_summary = Some(summarize(findings));
        return Ok(());
    }
    let check = |document: &BaselineData| {
        baseline::check_save(
            project_root,
            options,
            config,
            &inputs.discovery,
            diagnostics,
            document,
        )
    };
    let excluded_identities =
        baseline::excluded_baseline_identities(&inputs.suppressions.suppressed_findings);
    let files = function_blocks_by_file.keys().map(String::as_str).collect();
    let position = declaration_position_from_blocks(function_blocks_by_file, files);
    let (resolution, summary) = resolve_baseline(
        project_root,
        options,
        findings,
        &position,
        &excluded_identities,
        whole_project && ProjectCoverage::sources_complete(diagnostics),
        &check,
    )?;
    let (report, deltas, collisions) = baseline::split_baseline_resolution(resolution);
    if let Some(report) = &report {
        diagnostics.extend(baseline::review_diagnostic(
            &report.uncertain,
            !findings.is_empty(),
        ));
    }
    diagnostics.extend(baseline::collision_diagnostics(&collisions));
    inputs.baseline_report = report;
    inputs.per_rule_deltas = deltas;
    inputs.all_findings_summary = Some(summary);
    Ok(())
}

/// Collect the display path of every analysed source file, Rust or not.
///
/// `files` holds the discovered sources.
/// Returns the distinct display paths in sorted order; no files yield an empty set.
pub(crate) fn analysed_display_paths(files: &[SourceFile]) -> BTreeSet<String> {
    files.iter().map(|file| file.display_path.clone()).collect()
}

/// Collect the display paths of the Rust sources among the discovered files.
///
/// `files` holds the discovered sources; only those flagged as Rust count.
/// Returns the distinct Rust display paths in sorted order, empty when no file is Rust.
fn rust_display_paths(files: &[SourceFile]) -> BTreeSet<String> {
    files
        .iter()
        .filter(|file| file.is_rust)
        .map(|file| file.display_path.clone())
        .collect()
}

/// Compare what this run scans with the whole project, and record whether `diff_filter` removed Rust files.
///
/// `project_files` are the project's Rust files, `discovery` holds the selected ones, and `pre_diff_rust_paths` the ones selected before the diff.
/// Returns both path sets with `parse_incomplete` initially false.
fn project_coverage(
    project_files: &[SourceFile],
    discovery: &DiscoveryResult,
    pre_diff_rust_paths: &BTreeSet<String>,
    diff_filter: Option<&ResolvedDiffFilter>,
) -> ProjectCoverage {
    let analysed_rust_files = rust_display_paths(&discovery.files);
    // A diff that dropped Rust files leaves the scan partial whichever rules run, so the baseline reports no reviewed row as resolved.
    let diff_selection_narrowed = diff_filter.is_some_and(|filter| {
        !filter.explicit_ranges && !pre_diff_rust_paths.is_subset(&analysed_rust_files)
    });
    ProjectCoverage {
        discoverable_rust_files: rust_display_paths(project_files),
        analysed_rust_files,
        diff_selection_narrowed,
        parse_incomplete: false,
    }
}

/// Find Rust sources and Cargo manifests a whole-project scan would discover, independent of the selected paths and diff.
///
/// `project_root` is where discovery starts and `config` supplies its settings.
/// `options` is cloned with its paths replaced by `.` and its diff cleared, so every other discovery option still applies.
/// Returns files in path order. Only Rust sources count toward project coverage.
fn discover_project_rust_universe(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
) -> Vec<SourceFile> {
    let mut project_options = options.clone();
    project_options.paths = vec![PathBuf::from(".")];
    project_options.diff = None;
    project_rust_universe(discover_sources(project_root, &project_options, config).files)
}

/// Returns the Rust sources and Cargo manifests among the walked `files`, in their order.
fn project_rust_universe(mut files: Vec<SourceFile>) -> Vec<SourceFile> {
    files.retain(|file| file.is_rust || file.absolute_path.ends_with("Cargo.toml"));
    files
}

/// Returns true when `options` select the project root and nothing else, as an argument-free scan does.
fn scans_project_root(options: &AnalysisOptions) -> bool {
    matches!(options.paths.as_slice(), [] | [_])
        && options.paths.iter().all(|path| path == Path::new("."))
}

/// Check whether a caller's targets cover enough of the project to run project-wide rules in a test.
///
/// `project_root`, `options`, and `config` describe the requested scan and discovery policies.
/// Returns project coverage, or the diagnostic for an invalid diff selection.
#[cfg(test)]
pub(crate) fn project_coverage_for_test(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
) -> Result<ProjectCoverage, String> {
    let mut discovery = discover_sources(project_root, options, config);
    let diff_filter = resolve_diff_filter(project_root, options, &discovery.files)?;
    let pre_diff_rust_paths = rust_display_paths(&discovery.files);
    apply_diff_file_selection(&mut discovery, diff_filter.as_ref());
    Ok(project_coverage(
        &discover_project_rust_universe(project_root, options, config),
        &discovery,
        &pre_diff_rust_paths,
        diff_filter.as_ref(),
    ))
}

/// Work needed to honour the selected rules.
///
/// A caller who selects only text rules can finish without parsing Rust.
/// Project-wide rules can request the additional context needed to report results across files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnalysisCapabilities {
    pub(crate) parse_rust: bool,
    pub(crate) project_context: bool,
}

impl AnalysisCapabilities {
    /// Work out from the enabled rules whether the run must parse Rust and build the project context.
    ///
    /// `config` says which built-in and custom rules are enabled.
    /// Returns the capabilities the enabled built-in rules need; custom rules add none, and both stay false when no rule needs them.
    pub(crate) fn from_config(config: &Config) -> Self {
        let registry = rules::builtin_registry();
        let mut capabilities = Self {
            parse_rust: false,
            project_context: false,
        };

        for definition in registry.definitions() {
            if !config.is_rule_enabled(definition.id) {
                continue;
            }
            capabilities.include_builtin_rule(definition);
        }

        for rule in &config.custom_rules {
            if config.is_rule_enabled(&rule.id) {
                capabilities.include_custom_rule(rule);
            }
        }

        capabilities
    }

    /// Turn on the capabilities one enabled built-in rule needs.
    ///
    /// `definition` is the enabled rule: a project rule turns on Rust parsing and the project context, and a Rust rule turns on parsing.
    /// A text rule turns on parsing only when it needs the syntax tree; no rule ever turns a capability off.
    /// Returns unit.
    fn include_builtin_rule(&mut self, definition: &rules::RuleDefinition) {
        match definition.kind {
            rules::RuleKind::Project => {
                self.project_context = true;
                self.parse_rust = true;
            }
            rules::RuleKind::Rust => {
                self.parse_rust = true;
            }
            rules::RuleKind::Text => {
                if text_rule_needs_rust_ast(definition.id) {
                    self.parse_rust = true;
                }
            }
        }
    }

    /// Account for one enabled custom rule, whose every scope leaves the run's capabilities unchanged.
    ///
    /// `rule` is the custom rule; matching on its scope means a new scope will not compile until it is handled here.
    /// Returns unit.
    fn include_custom_rule(&mut self, rule: &CustomRule) {
        match rule.scope {
            CustomRuleScope::Text | CustomRuleScope::RustCode | CustomRuleScope::Comments => {}
        }
    }
}

/// Private-key findings read the syntax tree to prove a header-only constant is a native format detector,
/// so a run that selects only text rules still parses Rust when it includes this one.
///
/// `rule_id` is the id of the text rule being considered.
/// Returns true only for `sensitive-data.private-key`.
fn text_rule_needs_rust_ast(rule_id: &str) -> bool {
    rule_id == "sensitive-data.private-key"
}

/// Record this run's finding count and composite score in the history file when the options name one, and do nothing otherwise.
///
/// `project_root` and `config` are passed to the history writer, and `options` names the history file, if any.
/// `report` supplies the findings and evaluated-file count, and its diagnostics may gain entries from the history writer.
/// Returns unit.
pub(crate) fn record_history_if_requested(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
    report: &mut AnalysisReport,
) {
    if let Some(history_file) = &options.history_file {
        record_history(
            project_root,
            history_file,
            &report.findings,
            config,
            report.score.evaluated_files,
            &mut report.diagnostics,
        );
    }
}

/// Gather the scan results needed to assemble a report.
///
/// Findings, diagnostics, and suppressions explain what happened. Discovery records what the run could see.
/// Baseline and changed-region sections are present when the caller requested those comparisons.
pub(crate) struct ReportInputs {
    pub(crate) discovery: DiscoveryResult,
    pub(crate) diagnostics: Vec<RunDiagnostic>,
    pub(crate) findings: Vec<Finding>,
    pub(crate) baseline_report: Option<BaselineReport>,
    pub(crate) suppressions: ReportSuppressions,
    pub(crate) per_rule_deltas: Option<Vec<RuleDelta>>,
    pub(crate) suppressed_count: Option<usize>,
    pub(crate) all_findings_summary: Option<Summary>,
    pub(crate) all_findings: Vec<Finding>,
    pub(crate) machine_diff: Option<MachineDiffContext>,
}

/// Build the report's run block from the project root, the options and the current time.
///
/// `project_root` is shown as given, and `options` supplies the output format and fail-on level.
/// Returns the run info, stamped with the current UTC time in RFC 3339 form.
fn report_run_info(project_root: &Path, options: &AnalysisOptions) -> RunInfo {
    RunInfo {
        project_root: project_root.display().to_string(),
        format: options.format.as_str().to_string(),
        fail_on: options.fail_on.as_str().to_string(),
        generated_at: timestamp::utc_timestamp(),
    }
}

/// Turn the discovery result into the report's path section.
///
/// Returns the discovered paths in `discovery` except those that `diagnostics` identify as unreadable.
/// A parse error still counts as analysis because text rules could inspect the source.
fn report_path_summary(discovery: DiscoveryResult, diagnostics: &[RunDiagnostic]) -> PathSummary {
    let mut scanned = analysed_display_paths(&discovery.files);
    for diagnostic in diagnostics {
        if !matches!(
            diagnostic.diagnostic_type.as_str(),
            "read-error" | "read-skip-non-utf8"
        ) {
            continue;
        }
        if let Some(path) = &diagnostic.file_path {
            scanned.remove(path);
        }
    }
    PathSummary {
        analysed_files: discovery.files.len(),
        scanned: scanned.into_iter().collect(),
        ignored_paths: discovery.ignored_paths,
        ignored_path_details: discovery.ignored_path_details,
        missing_paths: discovery.missing_paths,
    }
}

/// Build the v3 envelope a run that could not start still owes a caller who asked for a machine format.
///
/// A run that never started has no findings and nothing discovered, so the envelope carries one
/// run-invalidating diagnostic and empty everything else. Printing only to stderr would leave a JSON consumer
/// with no diagnostic, no type and no run block to read, where every other port publishes all three.
///
/// `project_root` and `options` fill the run block and machine context.
/// `error` supplies the diagnostic category and message.
/// Returns the report with that single run-invalidating diagnostic and no findings, discovered paths, suppressions, baseline or deltas.
pub(crate) fn failed_run_report(
    project_root: &Path,
    options: &AnalysisOptions,
    error: &RunFailure,
) -> AnalysisReport {
    let mut report = build_report(
        project_root,
        options,
        &Config::default(),
        ReportInputs {
            discovery: DiscoveryResult {
                module_context: Vec::new(),
                complete_root: false,
                files: Vec::new(),
                missing_paths: Vec::new(),
                ignored_paths: Vec::new(),
                ignored_path_details: Vec::new(),
            },
            diagnostics: vec![RunDiagnostic {
                diagnostic_type: error.diagnostic_type().to_string(),
                message: error.message().to_string(),
                file_path: None,
                line: None,
                invalidates_run: Some(true),
            }],
            findings: Vec::new(),
            baseline_report: None,
            suppressions: ReportSuppressions {
                summaries: Vec::new(),
                suppressed_findings: Vec::new(),
            },
            per_rule_deltas: None,
            suppressed_count: None,
            all_findings_summary: None,
            all_findings: Vec::new(),
            machine_diff: None,
        },
    );
    report.machine_context.exit_code = RunOutcome::DiagnosticsFailed.numeric_code();
    report
}

/// Assemble the `gruff.analysis.v3` report from the collected inputs, computing the summary and score from the kept findings.
///
/// `project_root` and `options` fill the run block and machine context, `config` feeds the scoring, and `inputs` supplies every report section.
/// Returns the report, with the score's file count limited to Rust files; the pre-baseline findings in `inputs` are dropped.
pub(crate) fn build_report(
    project_root: &Path,
    options: &AnalysisOptions,
    config: &Config,
    inputs: ReportInputs,
) -> AnalysisReport {
    let ReportInputs {
        discovery,
        diagnostics,
        findings,
        baseline_report,
        suppressions,
        per_rule_deltas,
        suppressed_count,
        all_findings_summary,
        all_findings: _,
        machine_diff,
    } = inputs;
    let summary = summarize(&findings);
    // Only Rust files carry code to score, so the ratified denominator is narrower than
    // analysed_files, which also counts the text inputs the raw-text rules read.
    let evaluated_files = scoring::evaluated_rust_files(&discovery.files, &diagnostics);
    let score = score_report(&findings, config, evaluated_files);
    let machine_context = machine_contract::report_context(project_root, options, machine_diff);
    AnalysisReport {
        schema_version: "gruff.analysis.v3".to_string(),
        tool: ToolInfo {
            name: "gruff-rs".to_string(),
            version: VERSION.to_string(),
        },
        run: report_run_info(project_root, options),
        summary,
        paths: report_path_summary(discovery, &diagnostics),
        diagnostics,
        suppressions: suppressions.summaries,
        findings,
        suppressed_count,
        score,
        baseline: baseline_report,
        per_rule_deltas,
        suppressed_findings: suppressions.suppressed_findings,
        all_findings_summary,
        machine_context,
    }
}
