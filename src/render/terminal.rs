//! Present scan coverage and ordered examples without changing the underlying report.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const CAPPED: &[&str] = &[
    "docs.missing-errors-section",
    "docs.missing-panics-section",
    "docs.missing-param-doc",
    "docs.missing-public-doc",
    "docs.missing-return-doc",
    "docs.missing-safety-section",
];

/// Checked paths and the status that qualifies the terminal grade.
pub(crate) struct Coverage {
    checked: usize,
    pub(crate) status: &'static str,
}

impl Coverage {
    /// Count the paths in `report` that were read successfully and did not fail parsing.
    /// Returns failed for a fatal error even when other files were checked.
    pub(crate) fn from_report(report: &AnalysisReport) -> Self {
        // The scanned list already excludes read failures, but includes syntax errors.
        let mut failed_paths = BTreeSet::new();
        let mut fatal = false;
        for issue in report.diagnostics.iter().filter(|issue| issue.is_failure()) {
            match (issue.diagnostic_type.as_str(), &issue.file_path) {
                ("parse-error" | "read-error", Some(path)) => {
                    failed_paths.insert(path);
                }
                _ => fatal = true,
            }
        }
        let checked = report
            .paths
            .scanned
            .iter()
            .filter(|path| !failed_paths.contains(path))
            .count();
        let status = match (fatal, failed_paths.is_empty(), checked) {
            (true, _, _) | (_, false, 0) => "failed",
            (_, false, _) => "partial (grade covers checked files only)",
            (_, true, 0) => "empty selection",
            _ => "complete",
        };
        Self { checked, status }
    }

    /// Write the status and counts from `report` to `out` directly after the tally.
    /// Returns unit.
    pub(crate) fn write(&self, out: &mut String, report: &AnalysisReport) {
        let _ = writeln!(out, "Status: {}", self.status);
        if self.status == "empty selection"
            && report
                .machine_context
                .diff
                .as_ref()
                .is_some_and(|diff| diff.mode == "stdin" && diff.changed_files.is_empty())
        {
            out.push_str("Empty patch: no files checked.\n");
        }
        let _ = write!(
            out,
            "Files: {} checked · {} skipped",
            self.checked,
            report.paths.ignored_paths.len()
        );
        let mut reasons = BTreeMap::new();
        for detail in &report.paths.ignored_path_details {
            *reasons.entry(detail.source.as_str()).or_insert(0usize) += 1;
        }
        for (reason, count) in reasons {
            let _ = write!(out, " · {reason}: {count}");
        }
        out.push_str(" · list: paths.extensions.rs.paths.scanned\n");
        let reviewed = report
            .baseline
            .as_ref()
            .map_or(0, |baseline| baseline.suppressed);
        let _ = write!(
            out,
            "Review: {} active · {reviewed} baselined",
            report.summary.total
        );
        if reviewed > 0 {
            let _ = write!(out, " (grade excludes {reviewed} baselined findings)");
        }
        out.push('\n');
        self.unassessed(out, report);
    }

    /// Write the pillars in `report` that have no grade to `out`. Returns unit.
    fn unassessed(&self, out: &mut String, report: &AnalysisReport) {
        let missing: Vec<_> = report
            .score
            .pillars
            .iter()
            .filter(|pillar| !pillar.applicable || pillar.grade.is_none())
            .map(|pillar| pillar_label(pillar.pillar))
            .collect();
        if self.status == "failed" || report.score.pillars.is_empty() {
            out.push_str("Unassessed: all categories\n");
        } else if !missing.is_empty() {
            let _ = writeln!(out, "Unassessed: {}", missing.join(", "));
        }
    }
}

/// Repeat invalidating diagnostics from `report` at the end of `out` with retry guidance.
/// Returns unit.
pub(crate) fn failure_footer(out: &mut String, report: &AnalysisReport) {
    let mut incomplete = false;
    for issue in report.diagnostics.iter().filter(|issue| issue.is_failure()) {
        incomplete = true;
        let _ = writeln!(
            out,
            "{}: {}",
            issue.file_path.as_deref().unwrap_or("Scan"),
            issue.message
        );
    }
    if incomplete {
        out.push_str("Scan incomplete. Fix the reported errors and rerun the same command.\n");
    }
}

/// Returns the terminal rank of `pillar`, or None for an unranked custom pillar.
pub(crate) fn group(pillar: Pillar) -> Option<u8> {
    Some(match pillar {
        Pillar::Security | Pillar::SensitiveData => 1,
        Pillar::TestQuality => 2,
        Pillar::DeadCode
        | Pillar::Design
        | Pillar::Complexity
        | Pillar::Size
        | Pillar::Maintainability => 3,
        Pillar::Modernisation | Pillar::Naming | Pillar::Documentation => 4,
        Pillar::Waste => return None,
    })
}

/// Returns the pass, pillar group and severity rank of a visible `finding`.
fn priority(finding: &Finding) -> (u8, u8, u8) {
    // The registry test requires an explicit rank for every shipped rule.
    let group = group(finding.pillar).unwrap_or(u8::MAX);
    let severity = match finding.severity {
        Severity::Error => 0,
        Severity::Warning => 1,
        Severity::Advisory => 2,
    };
    let pass = match (group, severity) {
        (1, _) => 0,
        (_, 0) => 1,
        _ => 2,
    };
    (pass, group, severity)
}

/// Order `findings` for the terminal. Returns visible examples and omissions by rule.
pub(crate) fn examples(findings: &[Finding]) -> (Vec<&Finding>, BTreeMap<&str, usize>) {
    let mut shown: Vec<_> = findings.iter().collect();
    shown.sort_by_key(|finding| {
        (
            priority(finding),
            &finding.file_path,
            finding.line,
            &finding.rule_id,
        )
    });
    let mut counts = BTreeMap::new();
    let mut omitted = BTreeMap::new();
    shown.retain(|finding| {
        let rule = finding.rule_id.as_str();
        if !CAPPED.contains(&rule) {
            return true;
        }
        let count = counts.entry(rule).or_insert(0usize);
        *count += 1;
        if *count > 10 {
            *omitted.entry(rule).or_insert(0) += 1;
            return false;
        }
        true
    });
    (shown, omitted)
}
