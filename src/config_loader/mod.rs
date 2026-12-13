//! Load strict user configuration for analysis and non-analysis commands.
//!
//! The loader validates each public section before it can affect findings,
//! report output, or exit status. Missing config falls back to safe defaults.

use super::*;

mod custom_rules;
mod exclusions;
mod rule_settings;
mod selectors;
mod sensitive_exclusions;

pub(crate) use custom_rules::{parse_custom_rule, parse_severity_name};
pub(crate) use exclusions::{
    apply_exclusions_section, required_config_string, required_non_empty_config_string,
};
pub(crate) use rule_settings::{
    apply_custom_rule_settings, apply_selector_settings, insert_rule_setting, RuleSources,
};
#[cfg(test)]
pub(crate) use selectors::expand_rule_selector;
pub(crate) use selectors::{
    exact_rule_selector, expand_rule_selector_with_custom, expand_rule_selectors,
    parse_pillar_selector, pillar_rule_selector, rule_selector_catalog,
};
pub(crate) use sensitive_exclusions::{apply_sensitive_exclusions_section, SensitiveExclusionRule};

/// Config error for the removed `allowlists.secretPreviews` key; `apply_allowlists_section` appends `MIGRATE_CONFIG_HINT` to it.
pub(crate) const LEGACY_SECRET_PREVIEWS_ERROR: &str = "Config key \"allowlists.secretPreviews\" is removed in 0.6.0: FAMILY-CONTRACT.md section 5 makes category markers unconditional.";

/// Load the resolved config used by one analysis command.
/// An absent config path falls back to project discovery, while `--no-config` keeps safe defaults.
///
/// `project_root` is where a default config file is looked up, and `options` supplies the explicit config path and the `--no-config` flag.
/// Returns the default config with any found file's sections applied, or Err when the file cannot be read, parsed or validated.
pub(crate) fn load_config(
    project_root: &Path,
    options: &AnalysisOptions,
) -> Result<Config, String> {
    load_config_for(project_root, options.config.as_deref(), options.no_config)
}

/// Load config from an explicit path or project default for both analysing and support commands.
/// This keeps `check-ignore` explanations consistent with the settings users see in `analyse`.
///
/// `project_root` is searched for a default config file when `config_path`, an explicit user path, is None.
/// `no_config` set to true returns the defaults without looking for any file.
///
/// Returns the defaults with the file's sections applied, or the plain defaults when no path is given and no default file exists.
/// Err carries the message for a config file that cannot be read, parsed or validated.
pub(crate) fn load_config_for(
    project_root: &Path,
    config_path: Option<&Path>,
    no_config: bool,
) -> Result<Config, String> {
    let mut config = Config::default();
    // `--no-config` means the user explicitly requested registered defaults and no project file lookup.
    if no_config {
        return Ok(config);
    }

    // No explicit or discovered file means the command can proceed with the same safe defaults.
    let Some((path, value)) = read_config_value(project_root, config_path)? else {
        return Ok(config);
    };
    let named = config_error_display_name(&path, config_path);
    apply_config_value(&path, &value, &mut config)
        .map_err(|error| error.replace(&path.display().to_string(), &named))?;
    Ok(config)
}

/// Format a config file name for user- and machine-visible errors without leaking an absolute host path.
///
/// `resolved` is the canonical or joined filesystem path, and `typed` is the caller's `--config` argument if one was passed.
/// Returns the caller-typed path when given, otherwise the file's basename (or full display path if it has no basename).
fn config_error_display_name(resolved: &Path, typed: Option<&Path>) -> String {
    typed.map_or_else(
        || {
            resolved.file_name().map_or_else(
                || resolved.display().to_string(),
                |name| name.to_string_lossy().into_owned(),
            )
        },
        |given| given.display().to_string(),
    )
}

/// Read and parse the explicit config file or the first supported project default.
/// `None` means no config file exists; read errors explain practical issues such as a deleted or unreadable selected file.
///
/// `project_root` is searched for a default file when `config` is None; an explicit `config` path is resolved against the current directory.
/// Returns the resolved path with its parsed value, or None when no path was given and no default file exists.
/// Err also covers a current directory that cannot be resolved, invalid YAML and a retired `json` config extension.
pub(crate) fn read_config_value(
    project_root: &Path,
    config: Option<&Path>,
) -> Result<Option<(PathBuf, Value)>, String> {
    // An explicit path means what the user typed, relative to the launch directory as scan targets are; only the
    // discovered default is looked up at the project root.
    let config_path = match config {
        Some(path) => Some(absolutize(
            &std::env::current_dir()
                .map_err(|error| format!("unable to resolve current directory: {error}"))?,
            path,
        )),
        None => default_config_path(project_root),
    };
    // When the user has no config file, callers retain defaults rather than treating setup as an error.
    let Some(path) = config_path else {
        return Ok(None);
    };

    // The message reaches the analysis envelope, which may not publish a host path, so it names the file the way the
    // user typed it, or by its file name when it was discovered.
    let named = config_error_display_name(&path, config);
    let raw = fs::read_to_string(&path)
        .map_err(|error| format!("unable to read config {named}: {error}"))?;
    let value = parse_config_value(&path, &raw)
        .map_err(|error| error.replace(&path.display().to_string(), &named))?;
    Ok(Some((path, value)))
}

type ConfigSectionHandler = fn(&Value, &mut Config) -> Result<(), String>;

/// Apply config sections in dependency order: schema first, custom rules before their settings, and exclusions after all rule IDs exist.
/// This order keeps every user-facing validation error deterministic.
const CONFIG_SECTIONS: &[(&str, ConfigSectionHandler)] = &[
    ("schemaVersion", apply_schema_version_section),
    ("minimumSeverity", apply_display_floor_section),
    ("failOn", apply_minimum_severity_section),
    ("deepScanBudget", apply_deep_scan_budget_section),
    ("paths", apply_paths_section),
    ("allowlists", apply_allowlists_section),
    ("custom_rules", apply_custom_rules_section),
    ("rules", apply_rules_section),
    ("exclude", apply_exclusions_section),
    ("sensitiveExclusions", apply_sensitive_exclusions_section),
    ("gate", apply_gate_section),
];

/// Apply the paired deep-analysis limits after validating their public shape.
/// Missing members keep their defaults, while the diagnostic still records that the effective budget came from configuration.
///
/// `value` is the `deepScanBudget` section, and `config` has its budget replaced only when every member is valid.
/// Returns Err when the section is not an object or has an unknown key, a non-boolean `enabled`, or a limit that is not a positive integer.
/// Returns unit on success.
pub(crate) fn apply_deep_scan_budget_section(
    value: &Value,
    config: &mut Config,
) -> Result<(), String> {
    let mapping = value
        .as_object()
        .ok_or_else(|| "config key `deepScanBudget` must be an object".to_string())?;
    reject_unknown_keys(
        mapping,
        &["enabled", "maxLines", "maxBytes"],
        "deepScanBudget",
    )?;
    let enabled = match mapping.get("enabled") {
        Some(value) => value.as_bool().ok_or_else(|| {
            "config key `deepScanBudget.enabled` must be true or false".to_string()
        })?,
        None => config.deep_scan_budget.enabled,
    };
    let max_lines = parse_positive_budget_limit(
        mapping.get("maxLines"),
        "deepScanBudget.maxLines",
        config.deep_scan_budget.max_lines,
    )?;
    let max_bytes = parse_positive_budget_limit(
        mapping.get("maxBytes"),
        "deepScanBudget.maxBytes",
        config.deep_scan_budget.max_bytes,
    )?;
    config.deep_scan_budget = DeepScanBudget {
        enabled,
        max_lines,
        max_bytes,
        override_state: "config",
    };
    Ok(())
}

/// Read one optional deep-scan limit that must be a positive integer when present.
///
/// `value` is the configured member if present, `path` is its full config key for the error, and `default` is used when it is absent.
/// Returns the limit, `default` when `value` is None, or Err when the value is zero, negative, not an integer or too large for `usize`.
fn parse_positive_budget_limit(
    value: Option<&Value>,
    path: &str,
    default: usize,
) -> Result<usize, String> {
    let Some(value) = value else {
        return Ok(default);
    };
    let limit = value
        .as_u64()
        .and_then(|limit| usize::try_from(limit).ok())
        .filter(|limit| *limit > 0)
        .ok_or_else(|| format!("config key `{path}` must be a positive integer"))?;
    Ok(limit)
}

/// Validate a parsed config root and apply each present section to the command settings.
/// Missing required schema or unknown keys stop the user's command before analysis begins.
///
/// `path` names the config file in error messages, `value` is its parsed root, and `config` takes each section in `CONFIG_SECTIONS` order.
/// Returns Err when the root is not an object, has an unknown key or no `schemaVersion`, or a section fails; earlier sections stay applied.
/// Returns unit on success.
pub(crate) fn apply_config_value(
    path: &Path,
    value: &Value,
    config: &mut Config,
) -> Result<(), String> {
    let root = value
        .as_object()
        .ok_or_else(|| format!("config {} must be a JSON object", path.display()))?;
    let known_keys: Vec<&str> = CONFIG_SECTIONS.iter().map(|(key, _)| *key).collect();
    reject_unknown_keys(root, &known_keys, "config root")?;
    // Without a schema version, the analyser cannot safely interpret what the user intended.
    if !root.contains_key("schemaVersion") {
        return Err(format!(
            "config {} is missing the required `schemaVersion` field; this build expects `schemaVersion: {}`. Run `gruff-rs init --force` to regenerate.",
            path.display(),
            SCHEMA_VERSION
        ));
    }
    // Every supplied section is validated and applied in the stable dependency order above.
    for (key, handler) in CONFIG_SECTIONS {
        // An absent optional section leaves its current default or previously established value unchanged.
        if let Some(section_value) = root.get(*key) {
            handler(section_value, config)?;
        }
    }
    Ok(())
}

/// Validate the required config schema before any user setting can affect analysis.
///
/// `value` is the `schemaVersion` entry, and `config` records it once it equals `SCHEMA_VERSION`.
/// Returns Err when the entry is not a string or names a different schema version.
/// Returns unit on success.
pub(crate) fn apply_schema_version_section(
    value: &Value,
    config: &mut Config,
) -> Result<(), String> {
    let version = value.as_str().ok_or_else(|| {
        "config key `schemaVersion` must be a string (expected `gruff-rs.config.v1`)".to_string()
    })?;
    // A different version may have incompatible config meaning, so the user must regenerate or migrate before continuing.
    if version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schemaVersion `{version}`; this build expects `{SCHEMA_VERSION}`. Run `gruff-rs init --force` to regenerate."
        ));
    }
    config.schema_version = version.to_string();
    Ok(())
}

/// Apply the optional finding-count gate that determines the user's command outcome.
/// A null gate leaves gating disabled; an empty object uses unlimited caps and the registered behavior.
///
/// `value` is the `gate` section, and `config` gets the parsed gate unless the section is null.
/// Returns Err with the message from `parse_gate` when a non-null section is malformed.
/// Returns unit on success.
pub(crate) fn apply_gate_section(value: &Value, config: &mut Config) -> Result<(), String> {
    // A YAML null means the user has not enabled a finding-count gate.
    if !value.is_null() {
        config.gate = Some(parse_gate(value)?);
    }
    Ok(())
}

/// Parse one gate object into total, severity, outcome, and changed-scope limits.
/// Missing members retain the defaults users see when the gate section is empty.
///
/// `value` is the `gate` section, which must be an object whose keys are only `total`, `severity`, `onMatch` and `scope`.
/// Returns the gate, or Err when the section is not an object, has an unknown key, or any member fails its own check.
fn parse_gate(value: &Value) -> Result<Gate, String> {
    let mapping = value
        .as_object()
        .ok_or_else(|| "config key `gate` must be an object".to_string())?;
    reject_unknown_keys(mapping, &["total", "severity", "onMatch", "scope"], "gate")?;
    let mut gate = Gate {
        total: parse_gate_count(mapping, "total", "gate.total")?,
        ..Gate::default()
    };
    // Missing severity caps leave each severity unlimited for the user.
    if let Some(severity) = mapping.get("severity") {
        apply_gate_severity(severity, &mut gate)?;
    }
    // Missing `onMatch` retains the default command outcome when a cap is exceeded.
    if let Some(on_match) = mapping.get("onMatch") {
        gate.on_match = parse_gate_on_match(on_match)?;
    }
    // Missing scope keeps the historical current-report behavior rather than new-only comparison.
    if let Some(scope) = mapping.get("scope") {
        gate.scope = parse_gate_scope(scope)?;
    }
    Ok(gate)
}

/// Apply optional per-severity finding caps within the user's gate.
/// Missing caps remain unlimited and do not change the command outcome.
///
/// `value` is the `gate.severity` object, and `gate` has its `error`, `warning` and `advisory` caps overwritten from it.
/// Returns Err when `value` is not an object, has another key, or holds a cap that is not a non-negative integer.
/// Returns unit on success.
fn apply_gate_severity(value: &Value, gate: &mut Gate) -> Result<(), String> {
    let mapping = value
        .as_object()
        .ok_or_else(|| "config key `gate.severity` must be an object".to_string())?;
    reject_unknown_keys(mapping, &["error", "warning", "advisory"], "gate.severity")?;
    gate.error = parse_gate_count(mapping, "error", "gate.severity.error")?;
    gate.warning = parse_gate_count(mapping, "warning", "gate.severity.warning")?;
    gate.advisory = parse_gate_count(mapping, "advisory", "gate.severity.advisory")?;
    Ok(())
}

/// Parse one non-negative gate cap using its full config path for user errors.
/// `None` means the user left that count unlimited.
///
/// `mapping` is the object holding the cap, `key` is the member to read, and `path` is the full config key quoted in the error.
/// Returns the cap, None when `key` is absent, or Err when the value is not a non-negative integer.
fn parse_gate_count(
    mapping: &serde_json::Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<Option<u64>, String> {
    mapping
        .get(key)
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| format!("config key `{path}` must be a non-negative integer"))
        })
        .transpose()
}

/// Parse whether a matched gate fails the command or only warns the user.
///
/// `value` is the `gate.onMatch` entry.
/// Returns `GateOnMatch::Fail` for `fail`, `GateOnMatch::Warn` for `warn`, or Err for any other value.
fn parse_gate_on_match(value: &Value) -> Result<GateOnMatch, String> {
    match value.as_str() {
        Some("fail") => Ok(GateOnMatch::Fail),
        Some("warn") => Ok(GateOnMatch::Warn),
        _ => Err("config key `gate.onMatch` must be `fail` or `warn`".to_string()),
    }
}

/// Parse whether the gate counts new findings or every finding in the user's report.
/// An absent key is handled earlier and preserves the historical current-report scope.
///
/// `value` is the `gate.scope` entry.
/// Returns `GateScope::New` for `new`, `GateScope::All` for `all`, or Err for any other value.
fn parse_gate_scope(value: &Value) -> Result<GateScope, String> {
    match value.as_str() {
        Some("new") => Ok(GateScope::New),
        Some("all") => Ok(GateScope::All),
        _ => Err("config key `gate.scope` must be `new` or `all`".to_string()),
    }
}

/// Apply per-command severity thresholds that control whether findings produce a failing exit code.
/// A null section means the user wants no config override for any command.
///
/// `value` is the `failOn` section, and `config` gets one `minimum_severity` entry per command, replacing any earlier one.
/// Returns Err when the section is neither null nor an object, or an entry fails `parse_minimum_severity_entry`.
/// Entries applied before the failing one stay in `config`.
/// Returns unit on success.
pub(crate) fn apply_minimum_severity_section(
    value: &Value,
    config: &mut Config,
) -> Result<(), String> {
    // YAML null leaves every command on its CLI or built-in severity behavior.
    if value.is_null() {
        return Ok(());
    }
    let mapping = value
        .as_object()
        .ok_or_else(|| "config key `failOn` must be an object".to_string())?;
    // Each supported command receives its independently configured user threshold.
    for (command, threshold_value) in mapping {
        let threshold = parse_minimum_severity_entry(command, threshold_value)?;
        config.minimum_severity.insert(command.clone(), threshold);
    }
    Ok(())
}

/// Apply the display floor from a scalar `minimumSeverity`, refusing the per-command map that used to gate.
///
/// The map form is refused, not read, because it is valid YAML that used to gate a build.
/// Reading it as a display floor would change what a committed configuration does without changing what it says.
///
/// `value` is the `minimumSeverity` entry, and `config` gets its `display_floor` from it; null leaves it unchanged.
/// Returns Err for a map, a non-string, or a string that does not parse as a severity.
/// Returns unit on success.
fn apply_display_floor_section(value: &Value, config: &mut Config) -> Result<(), String> {
    // YAML null leaves the report showing everything it found.
    if value.is_null() {
        return Ok(());
    }
    if value.is_object() {
        return Err(format!(
            "config key `minimumSeverity` is the display floor in 0.6.0 and takes one severity, not a per-command \
             map; move the per-command exit gate to `failOn`, which is the key that gates the exit code. {}",
            crate::migrate_config::MIGRATE_CONFIG_HINT
        ));
    }
    let label = value.as_str().ok_or_else(|| {
        "config key `minimumSeverity` must be one severity: advisory, warning or error.".to_string()
    })?;
    config.display_floor = Some(label.parse().map_err(|_| {
        format!("config key `minimumSeverity` value `{label}` is not a severity: want advisory, warning or error.")
    })?);
    Ok(())
}

/// Parse one supported command threshold from user config.
/// Unknown commands fail because they cannot change an exit code and would otherwise mislead the user.
///
/// `command` is the `failOn` key, which must be `analyse` or `report`, and `threshold_value` is its configured threshold.
/// Returns the parsed threshold, or Err for another command, a non-string value, or a string that does not parse as a threshold.
fn parse_minimum_severity_entry(
    command: &str,
    threshold_value: &Value,
) -> Result<FailThreshold, String> {
    const GATING_COMMANDS: &[&str] = &["analyse", "report"];
    // Commands without a severity gate cannot honor this setting in the UI or exit status.
    if !GATING_COMMANDS.contains(&command) {
        return Err(format!(
            "unknown command `{command}` in `failOn`: gruff-rs's `{command}` does not gate exit code. Valid keys: analyse, report."
        ));
    }
    let threshold_str = threshold_value.as_str().ok_or_else(|| {
        format!(
            "config key `failOn.{command}` must be a string (one of advisory, warning, error, none)"
        )
    })?;
    threshold_str
        .parse()
        .map_err(|error| format!("config key `failOn.{command}`: {error}"))
}

/// Apply user path ignores and compile them for discovery and `check-ignore` explanations.
/// A missing ignore list leaves project discovery on its registered defaults.
///
/// `paths_value` is the `paths` section, and `config` has its ignored paths and their compiled matchers replaced when `ignore` is present.
/// Returns Err when the section is not an object, has a key other than `ignore`, or `ignore` is not an array of strings.
/// Returns unit on success.
pub(crate) fn apply_paths_section(paths_value: &Value, config: &mut Config) -> Result<(), String> {
    let paths = paths_value
        .as_object()
        .ok_or_else(|| "config key `paths` must be an object".to_string())?;
    reject_unknown_keys(paths, &["ignore"], "config key `paths`")?;
    // Only a supplied list changes which discovered paths the user sees in analysis.
    if let Some(ignore) = paths.get("ignore") {
        config.ignored_paths = string_array(ignore, "paths.ignore")?;
        config.ignored_path_matchers = compile_path_matchers(&config.ignored_paths);
    }
    Ok(())
}

/// Apply active naming allowlists and reject the removed `secretPreviews` key, even when its list is empty.
/// Invalid shapes stop the user's command before any setting can hide a finding.
///
/// `allowlists_value` is the `allowlists` section.
/// `config` has its accepted abbreviations replaced by `acceptedAbbreviations`, ASCII-lowercased, when that key is present.
/// Returns Err for a non-object section, an unknown key, an abbreviation list that is not an array of strings, or any `secretPreviews` key.
/// Returns unit on success.
pub(crate) fn apply_allowlists_section(
    allowlists_value: &Value,
    config: &mut Config,
) -> Result<(), String> {
    let allowlists = allowlists_value
        .as_object()
        .ok_or_else(|| "config key `allowlists` must be an object".to_string())?;
    reject_unknown_keys(
        allowlists,
        &["acceptedAbbreviations", "secretPreviews"],
        "config key `allowlists`",
    )?;
    // A supplied abbreviation list replaces the defaults shown to naming rules.
    if let Some(abbreviations) = allowlists.get("acceptedAbbreviations") {
        config.accepted_abbreviations =
            string_array(abbreviations, "allowlists.acceptedAbbreviations")?
                .into_iter()
                .map(|value| value.to_ascii_lowercase())
                .collect();
    }
    // Presence is the test, not content: an empty list reads as configured redaction just as a populated one does.
    if allowlists.contains_key("secretPreviews") {
        return Err(format!(
            "{LEGACY_SECRET_PREVIEWS_ERROR} {}",
            crate::migrate_config::MIGRATE_CONFIG_HINT
        ));
    }
    Ok(())
}

/// Apply selectors, custom settings, and per-rule overrides from the user's `rules` object.
/// Missing entries retain registry defaults, while unknown or malformed entries fail before analysis.
///
/// `rules_value` is the `rules` section, read against the built-in registry and the custom rules already in `config`.
/// `config` receives the selectors and per-rule settings; keys other than `select`, `ignore` and `custom` are treated as rule IDs.
/// Returns Err when the section is not an object or a selector or rule setting is invalid; earlier settings stay in `config`.
/// Returns unit on success.
pub(crate) fn apply_rules_section(rules_value: &Value, config: &mut Config) -> Result<(), String> {
    let registry = rules::builtin_registry();
    let rules = rules_value
        .as_object()
        .ok_or_else(|| "config key `rules` must be an object".to_string())?;

    apply_selector_settings(
        rules,
        &registry,
        &config.custom_rules,
        &mut config.selectors,
    )?;
    apply_custom_rule_settings(
        rules,
        &registry,
        &config.custom_rules,
        &mut config.rule_settings,
    )?;
    // Remaining keys are individual rule settings after the three reserved selector groups.
    for (key, rule_value) in rules {
        // Reserved groups were applied above and are not individual rule IDs.
        if matches!(key.as_str(), "select" | "ignore" | "custom") {
            continue;
        }
        insert_rule_setting(
            key,
            rule_value,
            RuleSources {
                registry: &registry,
                custom_rules: &config.custom_rules,
            },
            &mut config.rule_settings,
            "rules",
        )?;
    }
    Ok(())
}

/// Parse the custom rules users added to project config, reject duplicate IDs, and order them by ID.
/// An empty list means no project-defined rules are added to the built-in catalogue.
///
/// `custom_rules_value` is the `custom_rules` list, and `config` gets the parsed list as its custom rules only when every entry is valid.
/// Returns Err when the section is not an array, an entry fails `parse_custom_rule`, or two entries share an ID.
/// Returns unit on success.
pub(crate) fn apply_custom_rules_section(
    custom_rules_value: &Value,
    config: &mut Config,
) -> Result<(), String> {
    let registry = rules::builtin_registry();
    let entries = custom_rules_value
        .as_array()
        .ok_or_else(|| "config key `custom_rules` must be an array".to_string())?;
    // The resolved custom catalogue starts empty and receives only validated user entries.
    let mut custom_rules = Vec::new();
    let mut seen = BTreeSet::new();
    // Each configured rule is validated with its list position for actionable user errors.
    for (index, entry_value) in entries.iter().enumerate() {
        let custom_rule = parse_custom_rule(index, entry_value, &registry)?;
        // Duplicate IDs would make rule settings and report entries ambiguous for the user.
        if !seen.insert(custom_rule.id.clone()) {
            return Err(format!(
                "duplicate custom rule id `{}` in config key `custom_rules[{index}].id`",
                custom_rule.id
            ));
        }
        custom_rules.push(custom_rule);
    }
    custom_rules.sort_by(|left, right| left.id.cmp(&right.id));
    config.custom_rules = custom_rules;
    Ok(())
}

/// Find the first supported default config file in the user's project root.
/// `None` means the project has not created Gruff config yet.
///
/// `project_root` is joined with each name in `DEFAULT_CONFIG_FILES`, in order, until the joined path exists.
/// Returns the first existing path, or None when no default file is present.
pub(crate) fn default_config_path(project_root: &Path) -> Option<PathBuf> {
    DEFAULT_CONFIG_FILES
        .iter()
        .map(|file_name| project_root.join(file_name))
        .find(|path| path.exists())
}

/// Parse YAML config selected by the user and reject the retired JSON format with a migration hint.
/// Syntax errors can occur after a user edits indentation, quotes, or list structure in the config UI or editor.
///
/// `path` picks the format by its extension and names the file in errors, and `raw` is the file text to parse.
/// Returns the parsed value, or Err for invalid YAML or a `json` extension in any letter case; every other extension is read as YAML.
pub(crate) fn parse_config_value(path: &Path, raw: &str) -> Result<Value, String> {
    match path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "yaml" | "yml" => serde_yaml::from_str(raw)
            .map_err(|error| format!("invalid config YAML {}: {error}", path.display())),
        "json" => Err(format!(
            "unsupported config extension `json`; use .gruff-rs.yaml or another YAML config path instead: {}",
            path.display()
        )),
        _ => serde_yaml::from_str(raw)
            .map_err(|error| format!("invalid config YAML {}: {error}", path.display())),
    }
}

/// Confirm a rule exposes a numeric threshold before accepting the user's override.
/// Rules without that option fail closed so config never promises an unsupported UI control.
///
/// `registry` is the rule catalogue to search, and `rule_id` is the rule ID from the user's config.
/// Returns Ok when the rule has a numeric threshold, or Err when the ID is unknown or the rule has no threshold.
pub(crate) fn ensure_rule_supports_threshold(
    registry: &rules::RuleRegistry,
    rule_id: &str,
) -> Result<(), String> {
    let definition = registry.get(rule_id).ok_or_else(|| {
        if let Some(release) = crate::migrate_config::retired_rule_release(rule_id) {
            format!(
                "unknown rule id `{rule_id}` in config (retired in {release}). {}",
                crate::migrate_config::MIGRATE_CONFIG_HINT
            )
        } else {
            format!("unknown rule id `{rule_id}` in config")
        }
    })?;
    // Only catalogue rules with one numeric threshold can honor this user setting.
    if definition.threshold.is_some() {
        Ok(())
    } else {
        Err(format!(
            "config key `rules.{rule_id}.threshold` is only supported for rules with one numeric threshold"
        ))
    }
}

/// Reject config fields this build cannot interpret in the named user-facing section.
/// An empty object is valid when the section itself permits it.
///
/// `object` is the config mapping to check, `allowed` lists its accepted keys, and `context` names the section in the error.
/// Returns Ok when every key is allowed, or Err naming the first unknown key found.
pub(crate) fn reject_unknown_keys(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    // Every supplied key must map to a documented setting before the command may continue.
    for key in object.keys() {
        // An unknown key likely reflects a typo or newer schema and must not be silently ignored.
        if !allowed.iter().any(|allowed_key| allowed_key == key) {
            return Err(format!("unknown key `{key}` in {context}"));
        }
    }
    Ok(())
}

/// Parse a user config list whose entries must all be strings.
/// An empty array is valid and means the user configured no values for that setting.
///
/// `value` is the config entry to read, and `path` is its full config key quoted in errors.
/// Returns the strings in list order, or Err when `value` is not an array or an entry is not a string, naming that entry's index.
pub(crate) fn string_array(value: &Value, path: &str) -> Result<Vec<String>, String> {
    let array = value
        .as_array()
        .ok_or_else(|| format!("config key `{path}` must be an array"))?;
    array
        .iter()
        .enumerate()
        .map(|(index, item)| {
            item.as_str()
                .map(String::from)
                .ok_or_else(|| format!("config key `{path}[{index}]` must be a string"))
        })
        .collect()
}
