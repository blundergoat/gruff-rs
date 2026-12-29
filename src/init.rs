//! Write a small starter or refresh an existing project without pinning registry defaults.

use crate::cli::{InitArgs, OutputWriter};
use crate::config::{Config, DeepScanBudget, DEFAULT_ABBREVIATIONS, SCHEMA_VERSION};
use crate::config_loader::apply_config_value;
use crate::rules::{builtin_registry, OptionValueKind};
use crate::Severity;
use serde_json::{json, Value};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

const DEFAULT_CONFIG_FILE: &str = ".gruff-rs.yaml";

const HEADER: &str = "\
# gruff-rs default configuration.
# Rules inherit the installed defaults. See `gruff-rs list-rules` for details.
# For an existing project, run `gruff-rs analyse --generate-baseline` after review.
# Write entries by hand under sensitiveExclusions. Each requires a rule, path and reason.
";

const RULE_EXAMPLE: &str = "\
# Uncomment to override the file length limit.
# rules:
#   size.file-length:
#     threshold: 800
#     severity: warning
";

const DEFAULT_IGNORE_PATTERNS: &[&str] = &[
    ".agents/**",
    ".antigravitycli/**",
    ".claude/**",
    ".codex/**",
    ".goat-flow/**",
    "target/**",
    "node_modules/**",
];

/// Preview or save the starter selected by `args`, reporting successful writes via `writer`.
/// Returns exit 2 if the destination cannot be safely refreshed and success otherwise.
pub(crate) fn run_init(args: InitArgs, writer: OutputWriter) -> ExitCode {
    let output = &args.output;
    if !args.stdout && !args.force && output.exists() {
        eprintln!(
            "gruff-rs: refusing to overwrite existing {}; pass --force to replace it",
            output.display()
        );
        return ExitCode::from(2);
    }

    // A device or a pipe cannot hold the config, and opening one may never end.
    if output.exists() && !output.is_file() {
        eprintln!(
            "gruff-rs: refusing to overwrite {}: it is not a regular file",
            output.display()
        );
        return ExitCode::from(2);
    }

    let (body, removed) = match render_config(output) {
        Ok(rendered) => rendered,
        Err(error) => {
            eprintln!("gruff-rs: cannot regenerate {}: {error}", output.display());
            return ExitCode::from(2);
        }
    };
    if args.stdout {
        writer.emit_unconditional(&body);
        return ExitCode::SUCCESS;
    }
    if let Err(error) = fs::write(output, &body) {
        eprintln!("gruff-rs: unable to write {}: {error}", output.display());
        return ExitCode::from(2);
    }

    if !removed.is_empty() {
        writer.emit_unconditional(&format!(
            "Removed settings matching current defaults: {}",
            removed.join(", ")
        ));
    }
    writer.emit_unconditional(&format!(
        "Wrote default config to {}\nRun `gruff-rs analyse --generate-baseline` to accept today's findings as the starting point.",
        output.display()
    ));
    ExitCode::SUCCESS
}

/// Offer first-run config setup for analysis, summary, report, and dashboard commands.
/// A missing project root means there is nowhere safe to create the user's config.
///
/// `project_root` is the resolved project directory that would hold `.gruff-rs.yaml`; `None` skips the prompt entirely.
/// `config_override` is an explicit config path, and `no_config` and `no_interaction` are the user's opt-outs from config and prompts.
/// These three are passed to `prompt_when_config_missing` with the root, where setting any of them suppresses the prompt.
/// Returns unit.
pub(crate) fn prompt_for_command(
    project_root: Option<&Path>,
    config_override: Option<&Path>,
    no_config: bool,
    no_interaction: bool,
) {
    // Only a resolved project root gives the prompt a predictable destination to show the user.
    if let Some(root) = project_root {
        prompt_when_config_missing(root, config_override, no_config, no_interaction);
    }
}

/// Prompt to create `.gruff-rs.yaml` only during an interactive first run with no config choice.
/// Declining or using non-interactive flags leaves the user's project unchanged.
///
/// `project_root` is the directory whose `.gruff-rs.yaml` is checked and, after a `y` or `yes` answer, written with the default config.
/// `config_override` is an explicit config path, and `no_config` and `no_interaction` are the user's opt-outs from config and prompts.
/// Setting any of them skips the prompt, as does an existing config file or a stdin or stderr that is not a terminal.
/// Returns unit.
pub(crate) fn prompt_when_config_missing(
    project_root: &Path,
    config_override: Option<&Path>,
    no_config: bool,
    no_interaction: bool,
) {
    let target = project_root.join(DEFAULT_CONFIG_FILE);
    // Existing config choices or a non-interactive session mean the user should see no setup prompt.
    if !should_offer_init(&target, config_override, no_config, no_interaction) {
        return;
    }
    // A response other than `y` or `yes` means the user declined the file change.
    if !should_write_default_config(project_root) {
        return;
    }
    write_default_config_at(&target);
}

/// Decide whether the current command may show the first-run config prompt.
/// False means config already exists, the user chose config behavior, or the terminal cannot answer safely.
///
/// `target` is the config file the prompt would create; an existing file blocks the prompt.
/// A set `config_override`, a true `no_config`, or a true `no_interaction` blocks the prompt because the user already chose the behavior.
///
/// Returns `true` only when none of those apply and both stdin and stderr are terminals.
fn should_offer_init(
    target: &Path,
    config_override: Option<&Path>,
    no_config: bool,
    no_interaction: bool,
) -> bool {
    // Explicit config and interaction choices always override the automatic setup prompt.
    if no_config || config_override.is_some() || no_interaction {
        return false;
    }
    // An existing destination means setup is complete and must not be overwritten by a prompt.
    if target.exists() {
        return false;
    }
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Ask whether the user wants a default config and accept only an explicit affirmative response.
/// Input failure behaves like a decline so an interrupted terminal never creates a file.
///
/// `project_root` is shown in the stderr prompt as the directory missing `.gruff-rs.yaml`.
///
/// Returns `true` only when the trimmed stdin answer is `y` or `yes` in any letter case, and `false` for any other answer or a read error.
fn should_write_default_config(project_root: &Path) -> bool {
    let mut stderr = std::io::stderr();
    let _ = write!(
        stderr,
        "No {DEFAULT_CONFIG_FILE} found in {}. Generate one with `gruff-rs init`? [y/N] ",
        project_root.display()
    );
    let _ = stderr.flush();

    // The response starts empty because only text entered after the prompt can authorize the file.
    let mut response = String::new();
    // Closed stdin or a terminal read failure means the user did not authorize config creation.
    if std::io::stdin().read_line(&mut response).is_err() {
        return false;
    }
    matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Write a confirmed first-run config and report the outcome in the terminal UI.
/// Failures stay non-panicking because a permission change can occur after the user accepts the prompt.
///
/// `target` is the config file to write; the prompt only offers setup to unconfigured projects.
/// Returns unit.
fn write_default_config_at(target: &Path) {
    let mut stderr = std::io::stderr();
    match fs::write(target, render_default_config()) {
        Ok(()) => {
            let _ = writeln!(stderr, "Wrote {}", target.display());
            let _ = writeln!(
                stderr,
                "Run `gruff-rs analyse --generate-baseline` to accept today's findings as the starting point."
            );
        }
        Err(error) => {
            // For example, the user may accept setup just before the destination directory becomes read-only.
            let _ = writeln!(
                stderr,
                "gruff-rs: unable to write {}: {error}",
                target.display()
            );
        }
    }
}

/// Return a starter with project path seeds, a visible naming list and a loadable example.
pub(crate) fn render_default_config() -> String {
    let mut out = format!("{HEADER}\nschemaVersion: {SCHEMA_VERSION}\npaths:\n  ignore:\n");
    for pattern in DEFAULT_IGNORE_PATTERNS {
        out.push_str(&format!("    - {pattern}\n"));
    }
    append_allowlists_section(&mut out);
    out.push_str(RULE_EXAMPLE);
    out
}

/// Append the naming seeds users retain when extending the replacement allowlist.
///
/// `out` is the config text being built and gains the `acceptedAbbreviations` list of `DEFAULT_ABBREVIATIONS` plus a trailing blank line.
/// Returns unit.
fn append_allowlists_section(out: &mut String) {
    out.push_str("allowlists:\n");
    out.push_str(
        "  # acceptedAbbreviations controls which short names naming.short-variable permits.\n",
    );
    out.push_str("  # Your list replaces the built-in entries. Keep the short names you use and\n");
    out.push_str("  # append project vocabulary below.\n");
    out.push_str("  acceptedAbbreviations:\n");
    // Every family seed remains visible so users know which short names work immediately.
    for abbreviation in DEFAULT_ABBREVIATIONS {
        out.push_str(&format!("    - {abbreviation}\n"));
    }
    out.push('\n');
}

/// Return YAML and removed key paths for the regular file at `path`, or a fresh starter when absent.
/// A malformed file or a change in scalar types on reload returns an error before any write.
pub(crate) fn render_config(path: &Path) -> Result<(String, Vec<String>), String> {
    if !path.exists() {
        return Ok((render_default_config(), vec![]));
    }
    let source = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let mut settings = crate::yaml::parse(&source)?;
    // Older files can omit the version. An explicit version still has to match.
    if let Some(root) = settings.as_object_mut() {
        root.entry("schemaVersion").or_insert(json!(SCHEMA_VERSION));
    }
    let mut config = Config::default();
    apply_config_value(path, &settings, &mut config)?;
    let mut defaults = config_defaults();
    // A positive selection enables the selected rules unless a local toggle explicitly disables one.
    for rule in &config.selectors.positive {
        if let Some(fields) = defaults["rules"].get_mut(rule) {
            fields["enabled"] = json!(true);
        }
    }
    let mut removed = Vec::new();
    remove_defaults(&mut settings, &defaults, "", &mut removed);
    // A missing ignore list means no project exclusions, including on upgrade.
    if settings.get("paths").is_none() {
        settings["paths"] = json!({"ignore":[]});
    }
    if settings
        .pointer("/allowlists/acceptedAbbreviations")
        .is_none()
    {
        settings["allowlists"]["acceptedAbbreviations"] = json!(DEFAULT_ABBREVIATIONS);
    }
    // Keep the schema first even though the YAML serializer sorts mapping keys.
    let mut sections = settings.clone();
    if let Some(root) = sections.as_object_mut() {
        root.remove("schemaVersion");
    }
    let yaml = serde_saphyr::to_string(&sections).map_err(|error| error.to_string())?;
    let yaml = yaml.replace(
        "\n  acceptedAbbreviations:",
        "\n  # Naming rules accept these short forms. Your list replaces the defaults.\n  acceptedAbbreviations:",
    );
    let example = if settings.get("rules").is_none() {
        RULE_EXAMPLE
    } else {
        ""
    };
    let body = format!("{HEADER}schemaVersion: {SCHEMA_VERSION}\n{yaml}\n{example}");
    let reloaded = crate::yaml::parse(&body)?;
    if reloaded != settings {
        return Err("settings changed on YAML reload".into());
    }
    apply_config_value(path, &reloaded, &mut Config::default())?;
    Ok((body, removed))
}

/// Return the installed settings in the same vocabulary used by earlier generated YAML.
fn config_defaults() -> Value {
    let budget = DeepScanBudget::default();
    let mut defaults = json!({
        "deepScanBudget":{"enabled":budget.enabled,"maxLines":budget.max_lines,"maxBytes":budget.max_bytes},
        "failOn":{"analyse":"advisory","report":"none"},
        "rules":{}
    });
    for def in builtin_registry().definitions() {
        let mut fields = json!({"enabled":def.default_enabled,"severity":severity_name(def.default_severity),"excludeFromScore":false});
        if let Some(threshold) = def.threshold {
            fields["threshold"] = json!(threshold.default);
        }
        for parameter in crate::rules::detector_parameters(def.id) {
            fields["thresholds"][parameter.name] = json!(parameter.default);
        }
        for option in def
            .options
            .iter()
            .filter(|option| option.value_kind == OptionValueKind::Boolean)
        {
            fields["options"][option.name] =
                json!(Config::boolean_option_default(def.id, option.name));
        }
        defaults["rules"][def.id] = fields;
    }
    defaults
}

/// Remove redundant fields from `value` using `defaults`, appending dotted paths under `prefix` to `removed`.
/// Threshold and severity must remain paired whenever one differs. Returns unit.
fn remove_defaults(value: &mut Value, defaults: &Value, prefix: &str, removed: &mut Vec<String>) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    let keep_pair = map.contains_key("threshold")
        && (map["threshold"].as_f64() != defaults["threshold"].as_f64()
            || map.get("severity") != defaults.get("severity"));
    map.retain(|key, setting| {
        let Some(default) = defaults.get(key) else {
            return true;
        };
        if keep_pair && matches!(key.as_str(), "threshold" | "severity") {
            return true;
        }
        let path = format!("{prefix}{key}");
        if setting.is_object() && default.is_object() {
            remove_defaults(setting, default, &format!("{path}."), removed);
            return !setting.as_object().is_some_and(|fields| fields.is_empty());
        }
        if is_default(key, setting, default) {
            removed.push(path);
            return false;
        }
        true
    });
}

/// Compare a supplied `setting` with its `default` for `key`. Returns true for equivalent
/// numeric limits and the null failOn placeholder emitted by older starters.
fn is_default(key: &str, setting: &Value, default: &Value) -> bool {
    setting == default
        || (setting.is_number() && setting.as_f64() == default.as_f64())
        || (key == "failOn" && setting.is_null())
}

/// Return the stable lowercase severity label written to user config.
fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Advisory => "advisory",
        Severity::Warning => "warning",
        Severity::Error => "error",
    }
}
