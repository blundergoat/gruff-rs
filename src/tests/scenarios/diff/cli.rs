use super::*;

/// Returns unit after checking that each visible option in the command tree explains its purpose.
#[test]
fn every_visible_option_has_help_text() {
    let mut root = Cli::command();
    root.build();
    let mut commands = vec![&root];
    let mut missing = Vec::new();
    while let Some(command) = commands.pop() {
        for arg in command.get_arguments() {
            if arg.is_positional() || arg.is_hide_set() {
                continue;
            }
            let help = arg.get_long_help().or_else(|| arg.get_help());
            if help.is_none_or(|text| text.to_string().trim().is_empty()) {
                missing.push(format!("{} {}", command.get_name(), arg.get_id()));
            }
        }
        commands.extend(command.get_subcommands());
    }
    assert!(missing.is_empty(), "Options missing help text: {missing:?}");
}

#[test]
pub(crate) fn diff_flags_accept_changed_region_forms() {
    // Git-executing modes require the --diff-git-unsafe opt-in (ADR-009 trust boundary).
    // The opt-in goes first: `--diff` allows hyphen values, so it would otherwise
    // swallow a trailing `--diff-git-unsafe` as its MODE.
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff-git-unsafe", "--diff"]).is_ok());
    assert!(
        Cli::try_parse_from(["gruff-rs", "analyse", "--diff-git-unsafe", "--diff", "-"]).is_ok()
    );
    assert!(Cli::try_parse_from([
        "gruff-rs",
        "analyse",
        "--diff-git-unsafe",
        "--since",
        "HEAD"
    ])
    .is_ok());
    // ...and are rejected without it.
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff"]).is_err());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--since", "HEAD"]).is_err());
    // Git-free modes need no opt-in.
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--changed-ranges", "3-3,8-10"]).is_ok());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--changed-scope", "hunk"]).is_ok());

    let mut command = Cli::command();
    let help = command
        .find_subcommand_mut("analyse")
        .expect("analyse subcommand exists")
        .render_long_help()
        .to_string();
    assert!(help.contains("--since"));
    assert!(help.contains("--changed-ranges"));
    assert!(help.contains("--changed-scope"));
    assert!(!help.contains("--diff-git-unsafe"));
}
