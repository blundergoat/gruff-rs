//! Parse config files and GitHub workflows with consistent scalar types and bounded alias expansion.
//! The settings loader accepts repeated keys, but rewriting a file or checking job permissions requires an unambiguous mapping.

use serde_json::Value;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, UserMessageFormatter};

/// Returns the document in `source` as a tree of values, or an error for duplicate keys, invalid YAML or exceeded limits.
pub(crate) fn parse(source: &str) -> Result<Value, String> {
    parse_document(source, DuplicateKeyPolicy::Error)
}

/// Returns the effective settings in `source`, or a parse error if the document is invalid or exceeds a limit.
/// Pass repeated keys to the map so the last setting still wins when loading an existing config.
pub(crate) fn parse_settings(source: &str) -> Result<Value, String> {
    parse_document(source, DuplicateKeyPolicy::PassThrough)
}

/// Parse `source` using the caller's `duplicate_keys` policy and the default limits on depth and alias expansion.
/// Returns the parsed value or a diagnostic for the person editing the YAML file.
fn parse_document(source: &str, duplicate_keys: DuplicateKeyPolicy) -> Result<Value, String> {
    let options = serde_saphyr::options! {
        duplicate_keys: duplicate_keys,
        // Expanding a merge could hide a literal `<<` key from config validation or workflow permission checks.
        merge_keys: MergeKeyPolicy::AsOrdinary,
        // Preserve strings such as `on`, `off` and `007` when reading untyped settings and step inputs.
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
        lowercase_radix_prefixes_only: true,
        reject_unsupported_tags: true,
        // Config errors can reach CI logs. Avoid copying nearby private values into a diagnostic.
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options(source, options)
        .map_err(|error| error.render_with_formatter(&UserMessageFormatter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A workflow's merge key must stay visible to permission checks even when its alias points at a concrete job.
    #[test]
    fn workflow_merge_key_stays_literal() {
        let workflow =
            parse("on: push\njob: &job {steps: []}\njobs: {<<: *job}\n").expect("valid alias");
        assert_eq!(workflow["on"], "push");
        assert_eq!(workflow["jobs"], json!({"<<": {"steps": []}}));
    }

    /// A missing bracket should not copy nearby config values into CI logs.
    #[test]
    fn malformed_config_omits_source_snippets() {
        let error =
            parse_settings("paths: {ignore: [private-directory").expect_err("unclosed list");
        assert!(!error.contains("private-directory"));
    }

    /// Loading reads the effective threshold, but a migration must never silently discard the earlier setting.
    #[test]
    fn repeated_thresholds_are_read_but_not_rewritten() {
        let input = "failOn: {analyse: error, analyse: none}\n";
        let settings =
            crate::config_loader::parse_config_value(std::path::Path::new("config.yaml"), input)
                .expect("last threshold applies");
        assert_eq!(settings["failOn"]["analyse"], "none");
        let error =
            crate::migrate_config::migrate_config_text(input).expect_err("ambiguous migration");
        assert!(
            error.contains("analyse") && !error.contains("DuplicateKeyPolicy"),
            "{error}"
        );
    }

    /// The CLI has no way to choose which document controls its exit status.
    #[test]
    fn config_must_be_a_single_document() {
        let input = "failOn: {analyse: error}\n---\nfailOn: {analyse: none}\n";
        let error = parse_settings(input).expect_err("ambiguous exit policy");
        assert!(
            error.contains("document") && !error.contains("from_str_multiple"),
            "{error}"
        );
    }
}
