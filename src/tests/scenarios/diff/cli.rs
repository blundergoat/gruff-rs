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
fn diff_base_selects_the_requested_ref_and_requires_git_opt_in() {
    for flags in [
        vec!["--diff-base", "HEAD~1"],
        vec!["--diff", "--diff-base", "HEAD~1"],
        vec!["--diff-base", "HEAD~1", "--diff"],
    ] {
        let mut argv = vec!["gruff-rs", "analyse", "."];
        argv.extend(flags);
        let error = Cli::try_parse_from(&argv)
            .err()
            .expect("missing Git opt-in");
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        argv.push("--diff-git-unsafe");
        let Commands::Analyse(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("expected analyse");
        };
        let options = crate::options_from_analyse(*args, FailThreshold::None);
        assert!(matches!(options.diff, Some(DiffSelection::Git { mode, .. }) if mode == "HEAD~1"));
    }
    for (flag, value) in [
        ("--diff", "-"),
        ("--diff", "staged"),
        ("--diff-patch", "-"),
        ("--since", "HEAD"),
        ("--changed-ranges", "1-2"),
    ] {
        let error = Cli::try_parse_from([
            "gruff-rs",
            "analyse",
            "--diff-git-unsafe",
            "--diff-base",
            "HEAD",
            flag,
            value,
        ])
        .err()
        .expect("conflicting selectors");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}

#[test]
pub(crate) fn diff_flags_accept_changed_region_forms() {
    // Git-executing modes require the --diff-git-unsafe opt-in (ADR-019 trust boundary).
    // A bare --diff must leave the next option for Clap, including the opt-in itself.
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff", "--diff-git-unsafe"]).is_ok());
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
    // Omitting the mode still selects a working-tree diff, so even a bare `--diff` requires the opt-in.
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff"]).is_err());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff", "HEAD"]).is_err());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff", "staged"]).is_err());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff", "unstaged"]).is_err());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--since", "HEAD"]).is_err());
    // Git-free modes (including literal `--diff -` reading stdin) need no opt-in.
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff", "-"]).is_ok());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff=-"]).is_ok());
    assert!(Cli::try_parse_from(["gruff-rs", "hook", "--diff", "-"]).is_ok());
    assert!(Cli::try_parse_from(["gruff-rs", "hook", "--diff=-"]).is_ok());
    assert!(
        Cli::try_parse_from(["gruff-rs", "hook", "--changed-ranges", "1-2", "--diff", "-"])
            .is_err()
    );
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--diff-patch", "-"]).is_ok());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--changed-ranges", "3-3,8-10"]).is_ok());
    assert!(Cli::try_parse_from(["gruff-rs", "analyse", "--changed-scope", "hunk"]).is_ok());
    // Hyphen-prefixed Git refs are rejected before invoking Git even when --diff-git-unsafe is set.
    let dir = tempdir().expect("tempdir");
    let rejected = crate::changed_region::git_diff_patch(dir.path(), "--ext-diff", &[]);
    assert!(
        rejected
            .as_ref()
            .is_err_and(|msg| msg.contains("cannot start with `-`")),
        "expected hyphen ref rejection, got {rejected:?}"
    );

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

    // ADR-019: hidden --diff-git-unsafe must stay absent from hook --help too.
    let hook_help = command
        .find_subcommand_mut("hook")
        .expect("hook subcommand exists")
        .render_long_help()
        .to_string();
    assert!(!hook_help.contains("--diff-git-unsafe"));

    // Empty --diff-patch <file> stays fail-closed (only stdin `-` accepts zero bytes).
    let empty_patch = dir.path().join("empty.patch");
    fs::write(&empty_patch, "").expect("write empty patch");
    let mut options = default_test_options();
    options.diff = Some(DiffSelection::Patch {
        path: empty_patch,
        scope: ChangedScope::Symbol,
    });
    let empty_file_result = crate::changed_region::resolve_diff_filter(dir.path(), &options, &[]);
    assert!(
        empty_file_result
            .as_ref()
            .is_err_and(|msg| msg.contains("is not a parseable unified diff")),
        "expected empty --diff-patch file rejection, got {:?}",
        empty_file_result.err()
    );
}
