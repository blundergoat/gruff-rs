//! Define the clap argument structs for every `gruff-rs` subcommand and its CLI flags.
//!
//! Keeps flag help text, conflict rules, and default values in one place so `analyse`, `report`, `hook`, `init`, `dashboard`,
//! `migrate-config`, and catalogue commands parse user invocations consistently.

use super::*;

const SUBCOMMAND_HELP_TEMPLATE: &str = "\
{before-help}\x1b[1m\x1b[33mDescription:\x1b[0m\n  {about}\n\n\
\x1b[1m\x1b[33mUsage:\x1b[0m\n  {usage}\n\n\
{all-args}{after-help}";

#[derive(Args, Clone, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct AnalyseArgs {
    /// Keep configured rules (default) or run and score only security and sensitive-data.
    #[arg(long, value_enum, default_value = "default")]
    pub(crate) profile: Profile,
    /// Files or directories to scan. Defaults to the current directory.
    #[arg(value_name = "paths")]
    pub(crate) paths: Vec<PathBuf>,
    /// Load project settings from this configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Use built-in settings without loading the project configuration file.
    #[arg(long, conflicts_with = "config")]
    pub(crate) no_config: bool,
    /// Override paired deep Rust-analysis limits, or disable the budget.
    #[arg(long, value_name = "LINES:BYTES|off")]
    pub(crate) deep_scan_budget: Option<DeepScanBudgetOverride>,
    /// Choose how to display the analysis results.
    #[arg(long, default_value = "text")]
    pub(crate) format: OutputFormat,
    /// Severity gate. Defaults to `advisory`. Falls back to
    /// `failOn.analyse:` in `.gruff-rs.yaml` when omitted.
    #[arg(long)]
    pub(crate) fail_on: Option<FailThreshold>,
    /// Fail only on findings new since the baseline: alias for gate `scope: new`
    /// with a default `error: 0` cap. Requires a baseline (`--baseline` or a
    /// `gruff-baseline.json`); without one the run is a config error (exit 2).
    #[arg(long)]
    pub(crate) fail_on_new: bool,
    /// Include paths ignored by Git ignore files or built-in default dirs; config `paths.ignore` and VCS internals remain blocked.
    #[arg(long)]
    pub(crate) include_ignored: bool,
    /// Limit findings to changes in a unified stdin patch (`-`, Git-free) or a Git diff (`working-tree`, `staged`, `unstaged`, or a Git ref).
    /// Git-executing modes require the unsafe-Git opt-in; literal `-` reads stdin without executing Git. `--diff-patch` remains an alias.
    #[arg(
        long,
        value_name = "MODE",
        num_args = 0..=1,
        default_missing_value = "working-tree"
    )]
    pub(crate) diff: Option<String>,
    /// Compare the working tree with REF, with or without a bare `--diff`. Requires the unsafe-Git opt-in.
    #[arg(long, value_name = "REF", conflicts_with_all = ["since", "diff_patch", "changed_ranges"], requires = "diff_git_unsafe")]
    pub(crate) diff_base: Option<String>,
    /// Git base ref for changed-region filtering; executes Git, so it needs the unsafe-Git opt-in.
    #[arg(long, value_name = "REF", conflicts_with_all = ["diff", "diff_patch"], requires = "diff_git_unsafe")]
    pub(crate) since: Option<String>,
    /// Explicit changed line ranges such as 3-3,8-10.
    #[arg(long, value_name = "RANGES", conflicts_with_all = ["diff", "diff_patch", "since"])]
    pub(crate) changed_ranges: Option<String>,
    /// Changed-region scope: symbol or hunk.
    #[arg(long, default_value = "symbol")]
    pub(crate) changed_scope: ChangedScope,
    /// Limit findings to changes in a unified patch. Use `-` to read the patch from standard input.
    #[arg(long, value_name = "PATH", conflicts_with = "diff")]
    pub(crate) diff_patch: Option<PathBuf>,
    /// Record this run's finding count and score in the JSON history file.
    #[arg(long)]
    pub(crate) history_file: Option<PathBuf>,
    /// Apply a baseline file, defaulting to gruff-baseline.json when no path is provided.
    #[arg(long, num_args = 0..=1, default_missing_value = DEFAULT_BASELINE)]
    pub(crate) baseline: Option<PathBuf>,
    /// Write current findings to a baseline file, defaulting to gruff-baseline.json.
    #[arg(long, num_args = 0..=1, default_missing_value = DEFAULT_BASELINE)]
    pub(crate) generate_baseline: Option<PathBuf>,
    /// 0.5 baseline whose reviewed findings are carried into --generate-baseline; the original is left untouched.
    #[arg(long, value_name = "PATH", requires = "generate_baseline")]
    pub(crate) migrate_baseline: Option<PathBuf>,
    /// Overwrite a 0.5 baseline at the default path; without it a generate that would destroy the retreat path is refused.
    #[arg(long)]
    pub(crate) force: bool,
    /// Do not apply the default gruff-baseline.json file even when it exists.
    #[arg(long)]
    pub(crate) no_baseline: bool,
    /// Opt in to the Git-executing diff modes (`--diff`, `--diff-base`, `--since`). Git-free
    /// modes (`--diff-patch`, `--changed-ranges`) never need it.
    #[arg(long, hide = true)]
    pub(crate) diff_git_unsafe: bool,
    /// Display only findings at or above this severity. Never changes the exit code, the score, or a baseline.
    #[arg(long, value_name = "SEVERITY")]
    pub(crate) min_severity: Option<Severity>,
    /// Lowest confidence that reaches the exit gate, independent of severity. Never filters the report.
    #[arg(long, default_value = "low")]
    pub(crate) min_confidence: Confidence,
    /// Run only the named rules. Changes what executes, so the score moves with it.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub(crate) include_rule: Vec<String>,
    /// Do not run the named rules.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub(crate) exclude_rule: Vec<String>,
    /// Run only rules in the named pillars.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    pub(crate) include_pillar: Vec<String>,
    /// Do not run rules in the named pillars.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    pub(crate) exclude_pillar: Vec<String>,
    /// Show only the named rules in the report. Never changes execution or the score.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub(crate) show_rule: Vec<String>,
    /// Hide the named rules from the report.
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub(crate) hide_rule: Vec<String>,
    /// Show only the named pillars in the report.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    pub(crate) show_pillar: Vec<String>,
    /// Hide the named pillars from the report.
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    pub(crate) hide_pillar: Vec<String>,
    /// Parsed and accepted for cross-port compatibility; gruff-rs enforces no scan deadline on analyse.
    #[arg(long, value_name = "DURATION")]
    pub(crate) scan_timeout: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub(crate) enum HookFormat {
    Json,
}

#[derive(Args, Clone, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct HookArgs {
    /// Files or directories to scan. Defaults to the current directory.
    #[arg(value_name = "paths")]
    pub(crate) paths: Vec<PathBuf>,
    /// Load project settings from this configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Use built-in settings without loading the project configuration file.
    #[arg(long, conflicts_with = "config")]
    pub(crate) no_config: bool,
    /// Override paired deep Rust-analysis limits, or disable the budget.
    #[arg(long, value_name = "LINES:BYTES|off")]
    pub(crate) deep_scan_budget: Option<DeepScanBudgetOverride>,
    /// Emit the hook result as JSON.
    #[arg(long, default_value = "json")]
    pub(crate) format: HookFormat,
    /// Emit gruff.hook.v2 capability metadata and do not scan.
    #[arg(long)]
    pub(crate) capabilities: bool,
    /// Lowest severity that exits 1. The hook default of none keeps findings advisory.
    #[arg(long, default_value = "none")]
    pub(crate) fail_on: FailThreshold,
    /// Lowest confidence that reaches the exit gate, independent of severity.
    #[arg(long, default_value = "low")]
    pub(crate) min_confidence: Confidence,
    /// Exit 1 when any published finding is new against the applied baseline.
    #[arg(long)]
    pub(crate) fail_on_new: bool,
    /// Exit 1 when the run reports any diagnostic, however minor.
    #[arg(long)]
    pub(crate) fail_on_diagnostics: bool,
    /// Explicit changed line ranges such as 3-3,8-10.
    #[arg(long, value_name = "RANGES")]
    pub(crate) changed_ranges: Option<String>,
    /// Changed-region scope: symbol or hunk.
    #[arg(long, default_value = "symbol")]
    pub(crate) changed_scope: ChangedScope,
    /// Changed-region/new-only source: `-` reads a unified diff from stdin without executing Git.
    /// Git modes (`working-tree`, `staged`, `unstaged`, or a Git ref) require the unsafe-Git opt-in.
    #[arg(long, value_name = "MODE", conflicts_with = "baseline")]
    pub(crate) diff: Option<String>,
    /// Report oversized functions entering the upper band with --diff working-tree or a commit ref.
    #[arg(long)]
    pub(crate) report_size_crossings: bool,
    /// Apply a baseline file for native new-only comparison.
    #[arg(long, value_name = "PATH", conflicts_with = "diff")]
    pub(crate) baseline: Option<PathBuf>,
    /// Opt in to the Git-executing `--diff` mode. The Git-free modes
    /// (`--changed-ranges`, `--baseline`) never need it.
    #[arg(long, hide = true)]
    pub(crate) diff_git_unsafe: bool,
}

impl HookArgs {
    /// Check the hook's comparison options before scanning. A patch from stdin supplies changed lines but no prior sizes.
    /// `diff_is_git` excludes stdin. Returns the fatal diagnostic type and message for an incompatible request, or None.
    pub(crate) fn comparison_error(
        &self,
        diff_is_git: bool,
    ) -> Option<(&'static str, &'static str)> {
        let incompatible =
            self.fail_on_new || self.baseline.is_some() || self.changed_ranges.is_some();
        if self.report_size_crossings
            && (!self.diff_git_unsafe
                || incompatible
                || matches!(
                    self.diff.as_deref(),
                    None | Some("staged" | "unstaged" | "-" | "")
                ))
        {
            return Some((
                "usage-error",
                "--report-size-crossings requires only --diff working-tree or a commit ref",
            ));
        }

        // A new-only gate needs an earlier scan or baseline. A stdin patch supplies no Git base tree.
        if self.fail_on_new && self.baseline.is_none() && !diff_is_git {
            return Some((
                "baseline",
                "--fail-on-new requires --baseline or a Git --diff base",
            ));
        }

        None
    }

    /// Returns the commit for `revision` under `project_root`, or an error for a missing or ambiguous base.
    pub(crate) fn resolve_size_commit(
        project_root: &std::path::Path,
        revision: &str,
    ) -> Result<String, String> {
        let commit = crate::changed_region::git_output(
            project_root,
            &[
                "rev-parse".into(),
                "--verify".into(),
                "--end-of-options".into(),
                format!("{revision}^{{commit}}"),
            ],
        )?;
        // Git can resolve a short name such as origin to a local branch or the remote's default branch.
        // Count only exact matches because for-each-ref also lists unrelated refs below the same prefix.
        let names = [
            format!("refs/{revision}"),
            format!("refs/heads/{revision}"),
            format!("refs/tags/{revision}"),
            format!("refs/remotes/{revision}"),
            format!("refs/remotes/{revision}/HEAD"),
        ];
        let mut query = vec!["for-each-ref".into(), "--format=%(refname)".into()];
        query.extend_from_slice(&names);
        if crate::changed_region::git_output(project_root, &query)?
            .lines()
            .filter(|name| names.iter().any(|candidate| candidate == name))
            .count()
            > 1
        {
            return Err("ambiguous size comparison ref".into());
        }
        Ok(commit.trim().to_owned())
    }
}

#[derive(Args, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct ReportArgs {
    /// Keep configured rules (default) or run and score only security and sensitive-data.
    #[arg(long, value_enum, default_value = "default")]
    pub(crate) profile: Profile,
    /// Files or directories to scan. Defaults to the current directory.
    #[arg(value_name = "paths")]
    pub(crate) paths: Vec<PathBuf>,
    /// Choose the report format.
    #[arg(long, default_value = "html")]
    pub(crate) format: ReportFormat,
    /// Write the report to this file. By default the report goes to standard output.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// Load project settings from this configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Use built-in settings without loading the project configuration file.
    #[arg(long, conflicts_with = "config")]
    pub(crate) no_config: bool,
    /// Override paired deep Rust-analysis limits, or disable the budget.
    #[arg(long, value_name = "LINES:BYTES|off")]
    pub(crate) deep_scan_budget: Option<DeepScanBudgetOverride>,
    /// Severity gate. Defaults to `none`. Falls back to
    /// `failOn.report:` in `.gruff-rs.yaml` when omitted.
    #[arg(long)]
    pub(crate) fail_on: Option<FailThreshold>,
    /// Include paths ignored by Git ignore files or built-in default dirs; config `paths.ignore` and VCS internals remain blocked.
    #[arg(long)]
    pub(crate) include_ignored: bool,
    /// Do not apply the default gruff-baseline.json file even when it exists.
    #[arg(long)]
    pub(crate) no_baseline: bool,
}

#[derive(Args, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct DashboardArgs {
    /// Bind the dashboard server to this host.
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) host: String,
    /// Listen for dashboard requests on this port.
    #[arg(long, default_value_t = 8766)]
    pub(crate) port: u16,
    /// Set the directory the dashboard scans by default and the boundary for requested scans.
    #[arg(long, default_value = ".")]
    pub(crate) project_root: PathBuf,
    /// Default paired deep Rust-analysis limits for dashboard scans, or disable the budget.
    #[arg(long, value_name = "LINES:BYTES|off")]
    pub(crate) deep_scan_budget: Option<DeepScanBudgetOverride>,
}

#[derive(Args, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct ListRulesArgs {
    /// Render a single rule's detail card (description, options, escape
    /// hatches, false-positive shapes, related rules) instead of the
    /// flat catalogue.
    #[arg(value_name = "rule_id")]
    pub(crate) rule_id: Option<String>,
    /// Choose how to display the rule catalogue, selector matches or a single rule.
    #[arg(long, default_value = "text")]
    pub(crate) format: RuleListFormat,
    /// Preview the rules matched by one exact id, dotted prefix, or pillar selector.
    #[arg(long)]
    pub(crate) selector: Option<String>,
    /// Load custom rules from this project configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// List rules without loading the project configuration file.
    #[arg(long, conflicts_with = "config")]
    pub(crate) no_config: bool,
}

#[derive(Args, Clone, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct SummaryArgs {
    /// Files or directories to scan. Defaults to the current directory.
    #[arg(value_name = "paths")]
    pub(crate) paths: Vec<PathBuf>,
    /// Load project settings from this configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Use built-in settings without loading the project configuration file.
    #[arg(long, conflicts_with = "config")]
    pub(crate) no_config: bool,
    /// Override paired deep Rust-analysis limits, or disable the budget.
    #[arg(long, value_name = "LINES:BYTES|off")]
    pub(crate) deep_scan_budget: Option<DeepScanBudgetOverride>,
    /// Choose how to display the scan summary.
    #[arg(long, default_value = "text")]
    pub(crate) format: SummaryFormat,
    /// How many top rules and file offenders to list.
    #[arg(long, default_value_t = 10)]
    pub(crate) top: usize,
    /// Include paths ignored by Git ignore files or built-in default dirs; config `paths.ignore` and VCS internals remain blocked.
    #[arg(long)]
    pub(crate) include_ignored: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub(crate) enum CheckIgnoreFormat {
    Text,
    Json,
}

#[derive(Args, Clone, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct CheckIgnoreArgs {
    /// Paths to test against gruff's ignore policy. No analysis is run.
    #[arg(value_name = "paths", required = true)]
    pub(crate) paths: Vec<PathBuf>,
    /// Choose how to display the ignore decision for each path.
    #[arg(long, default_value = "text")]
    pub(crate) format: CheckIgnoreFormat,
    /// Load project settings from this configuration file.
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    /// Use built-in settings without loading the project configuration file.
    #[arg(long, conflicts_with = "config")]
    pub(crate) no_config: bool,
}

#[derive(Args, Clone, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct CompletionArgs {
    /// Shell to emit completions for.
    #[arg(long, default_value = "bash")]
    pub(crate) shell: Shell,
}

#[derive(Args, Clone, Debug)]
#[command(help_template = SUBCOMMAND_HELP_TEMPLATE)]
pub(crate) struct MigrateConfigArgs {
    /// The 0.5 config to read. It is never modified.
    #[arg(long)]
    pub(crate) config: PathBuf,
    /// Where to write the migrated config. Required unless --dry-run.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// Print what would change and write nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Args, Debug)]
pub(crate) struct InitArgs {
    /// Where to write the generated config. Defaults to .gruff-rs.yaml in the current directory.
    #[arg(long, default_value = ".gruff-rs.yaml")]
    pub(crate) output: PathBuf,
    /// Overwrite the output file if it already exists.
    #[arg(long)]
    pub(crate) force: bool,
    /// Print the generated config to stdout instead of writing to a file.
    #[arg(long, conflicts_with_all = ["output", "force"])]
    pub(crate) stdout: bool,
}

impl Cli {
    /// Parse CLI arguments from the process environment and enforce the ADR-019 `--diff-git-unsafe` gate on Git-executing `--diff` modes.
    ///
    /// Exits the process with clap's status code on parse or opt-in validation failure; returns the validated `Cli` on success.
    pub(crate) fn parse() -> Self {
        match Self::try_parse_from(std::env::args_os()) {
            Ok(cli) => cli,
            Err(error) => error.exit(),
        }
    }

    /// Parse CLI arguments from `itr` and reject any Git-executing `--diff <MODE>` that omits `--diff-git-unsafe`.
    ///
    /// Literal `--diff -` reads a unified patch from standard input without spawning Git and is therefore exempt from `--diff-git-unsafe`.
    /// Returns the validated `Cli`, or a `clap::Error` when parsing fails or a Git diff mode lacks `--diff-git-unsafe`.
    pub(crate) fn try_parse_from<I, T>(itr: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let cli = <Self as clap::Parser>::try_parse_from(itr)?;
        if let Commands::Hook(args) = &cli.command {
            // A Git ref can supply the comparison base for explicit ranges. A patch on stdin would supply a second set of changed lines.
            if args.changed_ranges.is_some() && args.diff.as_deref() == Some("-") {
                return Err(<Self as clap::CommandFactory>::command().error(
                    clap::error::ErrorKind::ArgumentConflict,
                    "`--changed-ranges` cannot be combined with `--diff -`",
                ));
            }
        }
        let needs_opt_in = match &cli.command {
            Commands::Analyse(args) => {
                if args.diff_base.is_some()
                    && !matches!(args.diff.as_deref(), None | Some("working-tree"))
                {
                    return Err(<Self as clap::CommandFactory>::command().error(
                        clap::error::ErrorKind::ArgumentConflict,
                        "`--diff-base` can only accompany a working-tree diff",
                    ));
                }
                !args.diff_git_unsafe && args.diff.as_deref().is_some_and(|mode| mode != "-")
            }
            Commands::Hook(args) => {
                !args.diff_git_unsafe && args.diff.as_deref().is_some_and(|mode| mode != "-")
            }
            _ => false,
        };
        if needs_opt_in {
            return Err(<Self as clap::CommandFactory>::command().error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "Git-executing `--diff <MODE>` requires `--diff-git-unsafe` (use `--diff -` for Git-free stdin patches)",
            ));
        }
        Ok(cli)
    }
}
