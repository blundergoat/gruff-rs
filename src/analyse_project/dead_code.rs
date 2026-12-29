//! Project-wide dead-code rule for private items that no analysed source refers to.
//!
//! A name found only at its declaration is a candidate for review. Macros and conditional compilation can hide genuine uses.
//! A partial scan therefore gets a `partial-context-rule-suppressed` diagnostic instead of findings.

use super::*;

/// Emits `dead-code.unused-private-item-candidate` for private items that appear unreferenced across the whole project.
///
/// `analyse_project` calls it after the identifier index is built; an item is flagged when its identifier appears at most once (its definition).
/// On partial coverage the counts are incomplete, so it emits only a `partial-context-rule-suppressed` diagnostic pointing at a full `analyse .`.
///
/// `context` supplies the project's item summaries, identifier counts and coverage, and `config` decides whether the rule is enabled.
/// `diagnostics` receives the suppression diagnostic on partial coverage, and `findings` gains one finding per flagged item.
/// Nothing is appended to either when the rule is disabled.
/// Returns unit.
pub(crate) fn analyse_project_dead_code_rules(
    context: &ProjectContext,
    config: &Config,
    diagnostics: &mut Vec<RunDiagnostic>,
    findings: &mut Vec<Finding>,
) {
    let rule_id = "dead-code.unused-private-item-candidate";
    if !config.is_rule_enabled(rule_id) {
        return;
    }
    if context.coverage.is_partial() {
        // Diff-narrowed runs with no private candidates or parse failures stay silent so quiet diffs pass --fail-on-diagnostics.
        let has_private_candidate = context.items.iter().any(is_private_item_candidate);
        if !context.coverage.diff_selection_narrowed
            || context.coverage.parse_incomplete
            || has_private_candidate
        {
            diagnostics.push(partial_context_rule_diagnostic(rule_id));
        }
        return;
    }

    for item in context
        .items
        .iter()
        .filter(|item| is_private_item_candidate(item))
    {
        if context.identifier_count(&item.name) > 1 {
            continue;
        }
        findings.push(unused_private_item_finding(rule_id, item));
    }
}

/// Builds the non-failing `partial-context-rule-suppressed` diagnostic recorded
/// when `rule_id` is skipped because the run did not cover the whole discoverable
/// Rust source universe under the project root.
///
/// Returns a diagnostic whose message names `rule_id` and asks for a `gruff-rs analyse .` run from the selected project root.
/// Its file, line and run-invalidation fields are left unset.
fn partial_context_rule_diagnostic(rule_id: &str) -> RunDiagnostic {
    RunDiagnostic {
        diagnostic_type: "partial-context-rule-suppressed".to_string(),
        message: format!(
            "Rule `{rule_id}` was skipped because this run did not analyse every discoverable Rust source under the selected project root; run `gruff-rs analyse .` from that root for authoritative dead-code signal."
        ),
        file_path: None,
        line: None,
        invalidates_run: None,
    }
}

/// Decides whether an item is eligible for the unused-private-item check before the caller consults its recorded identifier count.
///
/// `item` must have its `public`, `cfg_gated`, `test_context`, `trait_impl` and `exported_by_attr` flags all false.
/// Its kind must be function, struct, enum, trait, const, static or type alias, and its name must not be `main`.
/// An item that `is_intentionally_unused` accepts is not eligible.
///
/// Returns `true` only when all of these conditions hold, otherwise `false`.
fn is_private_item_candidate(item: &ItemSummary) -> bool {
    !item.public
        && !item.cfg_gated
        && !item.test_context
        && !item.trait_impl
        && !item.exported_by_attr
        && matches!(
            item.kind.as_str(),
            "function" | "struct" | "enum" | "trait" | "const" | "static" | "type alias"
        )
        && item.name != "main"
        && !crate::built_in_rules::is_intentionally_unused(&item.name, &item.file_path)
}

/// Builds the advisory, medium-confidence dead-code finding for a private item the caller judged unreferenced.
///
/// `rule_id` is the rule id stamped on the finding.
/// `item` is the flagged item; its kind, name, file path, line and module fill the message, location and metadata.
///
/// Returns the finding, using `item_symbol` for its symbol and marking it as a candidate in its metadata.
fn unused_private_item_finding(rule_id: &str, item: &ItemSummary) -> Finding {
    let symbol = item_symbol(item);
    Finding::new(FindingDescriptor {
        rule_id: rule_id.to_string(),
        message: format!(
            "Private {} `{}` is an unused candidate; no other discovered Rust source references its name.",
            item.kind, item.name
        ),
        file_path: item.file_path.clone(),
        line: Some(item.line),
        severity: Severity::Advisory,
        pillar: Pillar::DeadCode,
        confidence: Confidence::Medium,
        symbol: Some(symbol),
        remediation: Some(
            "Remove the item, make the reference explicit, or keep it documented if it is used through macros or cfg-specific builds."
                .to_string(),
        ),
        metadata: json!({ "kind": item.kind.as_str(), "module": item.module_path.as_str(), "candidate": true }),
    })
}
