//! Exercise the exit gates that decide whether an agent or CI run may continue, through the built `gruff-rs` binary.
//!
//! A gate that fails open lets an agent ship what the caller asked to block; one that blocks wrongly orders a change to
//! correct code. Covered: `hook --fail-on-new` against a Git base and against a baseline, the diagnostic severities the
//! bundled quality hook reads, and the `analyse --min-confidence` floor.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::{tempdir, TempDir};

/// A documented function with a medium-confidence `waste.unwrap-expect` finding for the exit gates to evaluate.
const UNWRAP_SOURCE: &str = "/// Old.\npub fn old(v: Option<i32>) -> i32 { v.unwrap() }\n";

/// Run the built binary from `cwd` with `command` split on single spaces, so no operand may contain a space.
/// Returns the exit status and captured stdout and stderr.
fn run(cwd: &Path, command: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gruff-rs"))
        .current_dir(cwd)
        .arg("--no-interaction")
        .args(command.split(' '))
        .output()
        .expect("run gruff-rs")
}

/// Returns the `key` array of the JSON report on `output`'s stdout, or panics with stdout and stderr when there is none.
fn rows(output: &Output, key: &str) -> Vec<Value> {
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
    report[key].as_array().cloned().unwrap_or_else(|| {
        panic!(
            "`{key}` is not an array in: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// A NUL byte in source makes `hook` exit 2 with a fatal `parse-error`; retired or misspelled IDs in suppression comments only warn.
///
/// Those `suppression-unknown-rule` warnings leave the default exit at 0, and `--fail-on-diagnostics` makes the same run exit 1.
/// Returns unit after checking the hook's default and diagnostic-gated exits.
#[test]
fn hook_checks_source_bytes_and_suppression_ids() {
    let root = unwrap_project();
    fs::write(root.path().join("bad.rs"), b"//! Bad source.\n// raw: \0\n").expect("source");
    let fatal = run(
        root.path(),
        "hook bad.rs --no-config --format json --deep-scan-budget 1:1",
    );
    assert_eq!(fatal.status.code(), Some(2));
    assert!(rows(&fatal, "diagnostics").iter().any(|note| {
        note["type"] == "parse-error" && note["severity"] == "fatal" && note["file"] == "bad.rs"
    }));

    fs::write(
        root.path().join("good.rs"),
        "//! Probe.\n// gruff: disable=complexity.npath, docs.missing-retun-doc, docs.missing-return-doc -- fixture\n\
         // gruff: disable=docs.malformed-list, -- invalid list fixture\n\
         /*\n gruff: disable=docs.missing-return-doc\n gruff: disable=docs.block-typo */\n\
         pub const DECOY: &str = \"// gruff: disable=docs.decoy-rule\";\n",
    )
    .expect("source");
    let control = run(root.path(), "hook good.rs --no-config --format json");
    assert_eq!(control.status.code(), Some(0));
    let warnings: Vec<Value> = rows(&control, "diagnostics")
        .into_iter()
        .filter(|note| note["type"] == "suppression-unknown-rule")
        .collect();
    assert_eq!(warnings.len(), 3);
    assert!(warnings.iter().any(|note| note["line"] == 6
        && note["message"]
            .as_str()
            .is_some_and(|message| message.contains("docs.block-typo"))));
    assert!(warnings
        .iter()
        .all(|note| note["severity"] == "warning" && note["file"] == "good.rs"));
    for id in ["complexity.npath", "docs.missing-retun-doc"] {
        assert!(warnings.iter().any(|note| note["message"]
            .as_str()
            .is_some_and(|message| message.contains(id))));
    }
    let gated = run(
        root.path(),
        "hook good.rs --no-config --format json --fail-on-diagnostics",
    );
    assert_eq!(gated.status.code(), Some(1));
}

/// Create a temporary project with package metadata, a README, and `src/lib.rs` holding `UNWRAP_SOURCE`.
/// Returns the directory, which deletes the project when dropped.
fn unwrap_project() -> TempDir {
    let project = tempdir().expect("project");
    let root = project.path();
    fs::create_dir_all(root.join("src")).expect("src");
    let manifest =
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\ndescription = \"d\"\nlicense = \"MIT\"\n";
    fs::write(root.join("Cargo.toml"), manifest).expect("manifest");
    fs::write(root.join("README.md"), "# demo\n").expect("readme");
    fs::write(root.join("src/lib.rs"), UNWRAP_SOURCE).expect("lib");
    project
}

/// Record everything in `root` as the first commit of a new Git repository, panicking with Git's stderr on failure.
/// Returns unit.
fn commit_all(root: &Path) {
    let steps = [
        "init -q",
        "config user.email dev@example.com",
        "config user.name Dev",
        "add .",
        "commit -q -m initial",
    ];
    for step in steps {
        let output = Command::new("git")
            .current_dir(root)
            .args(step.split(' '))
            .output()
            .expect("run git");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "git {step} failed: {stderr}");
    }
}

/// `hook --diff <ref> --fail-on-new` blocks only what the edit introduced, under the default `--fail-on none`.
///
/// A finding already in the Git base is dropped, so an untouched tree exits 0.
/// A finding added since the base is published as `baselineStatus: "new"` and exits 1.
#[test]
fn hook_diff_fail_on_new_blocks_only_findings_absent_from_the_git_base() {
    let project = unwrap_project();
    let root = project.path();
    commit_all(root);
    let gate = "hook . --diff working-tree --diff-git-unsafe --no-config --fail-on-new";

    let unchanged = run(root, gate);
    assert_eq!(unchanged.status.code(), Some(0));
    assert!(rows(&unchanged, "findings").is_empty());

    let added = "/// Added.\npub fn added(v: Option<i32>) -> i32 { v.unwrap() }\n";
    fs::write(root.join("src/lib.rs"), format!("{UNWRAP_SOURCE}{added}")).expect("edit");
    let edited = run(root, gate);
    assert_eq!(edited.status.code(), Some(1));
    let findings = rows(&edited, "findings");
    let rules: Vec<&Value> = findings.iter().map(|row| &row["ruleId"]).collect();
    assert!(
        rules.contains(&&Value::from("waste.unwrap-expect")),
        "{rules:?}"
    );
    let statuses: Vec<&Value> = findings.iter().map(|row| &row["baselineStatus"]).collect();
    assert!(
        statuses.iter().all(|status| *status == "new"),
        "{statuses:?}"
    );
}

/// A source-only edit cannot introduce a finding from an unchanged manifest. Changing the manifest can.
#[test]
fn hook_diff_compares_only_selected_manifest_findings() {
    let project = unwrap_project();
    let root = project.path();
    let path = root.join("Cargo.toml");
    let mut manifest = fs::read_to_string(&path).expect("manifest");
    manifest.push_str("[dependencies]\nold = { git = 'https://example.invalid/old' }\n");
    fs::write(&path, &manifest).expect("original dependency");
    commit_all(root);
    let gate = "hook . --diff working-tree --diff-git-unsafe --no-config --fail-on-new";

    fs::write(root.join("src/lib.rs"), format!("{UNWRAP_SOURCE}\n")).expect("source edit");
    let source_only = run(root, gate);
    let findings = rows(&source_only, "findings");
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(source_only.status.code(), Some(0));

    manifest.push_str("added = { git = 'https://example.invalid/added' }\n");
    fs::write(path, manifest).expect("new dependency");
    let changed = run(root, gate);
    assert_eq!(changed.status.code(), Some(1));
    assert_eq!(
        rows(&changed, "findings")
            .iter()
            .filter(|row| row["ruleId"] == "dependency.git-source")
            .count(),
        1
    );
}

/// Git quotes non-ASCII names by default. The working-tree gate must still see an untracked file.
#[test]
fn hook_diff_includes_untracked_unicode_paths() {
    let project = unwrap_project();
    let root = project.path();
    commit_all(root);
    fs::write(root.join("src/café.rs"), UNWRAP_SOURCE).expect("new source");
    let tracked = run(
        root,
        "hook . --diff HEAD --diff-git-unsafe --no-config --fail-on-new",
    );
    assert_eq!(tracked.status.code(), Some(0));
    assert!(rows(&tracked, "findings").is_empty());
    let result = run(
        root,
        "hook . --diff working-tree --diff-git-unsafe --no-config --fail-on-new",
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(rows(&result, "findings")
        .iter()
        .any(|row| { row["ruleId"] == "waste.unwrap-expect" && row["file"] == "src/café.rs" }));
}

/// A Git attribute can hide text hunks even when the source is readable.
#[test]
fn hook_diff_selects_binary_marked_rust_sources() {
    let project = unwrap_project();
    let root = project.path();
    fs::write(root.join(".gitattributes"), "*.rs -diff\n").expect("attributes");
    fs::write(root.join("src/lib.rs"), "pub fn old() {}\n").expect("original");
    commit_all(root);
    fs::write(root.join("src/lib.rs"), UNWRAP_SOURCE).expect("edit");
    let result = run(
        root,
        "hook . --diff HEAD --diff-git-unsafe --no-config --fail-on-new",
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(rows(&result, "findings")
        .iter()
        .any(|row| row["ruleId"] == "waste.unwrap-expect"));
}

/// Git lists a changed file under its real name, so naming it through a link must not skip it.
/// Each form must report the added finding and keep the old one hidden, as the real path does.
#[cfg(unix)]
#[test]
fn hook_diff_checks_changed_files_reached_through_links() {
    use std::os::unix::fs::symlink;

    let project = unwrap_project();
    let root = project.path();
    symlink("src", root.join("linked")).expect("directory link");
    symlink("src/lib.rs", root.join("linked.rs")).expect("file link");
    fs::write(
        root.join("src/other.rs"),
        format!(
            "{UNWRAP_SOURCE}/// Other.\npub fn other(v: Option<i32>) -> i32 {{ v.unwrap() }}\n"
        ),
    )
    .expect("alternate link target");
    commit_all(root);
    let added = "/// Added.\npub fn added(v: Option<i32>) -> i32 { v.unwrap() }\n";
    fs::write(root.join("src/lib.rs"), format!("{UNWRAP_SOURCE}{added}")).expect("edit");
    for mode in ["HEAD", "unstaged", "working-tree"] {
        for operand in ["src/lib.rs", "linked", "linked/lib.rs", "linked.rs"] {
            let result = run(
                root,
                &format!(
                    "hook {operand} --diff {mode} --diff-git-unsafe --no-config --fail-on-new"
                ),
            );
            assert_eq!(result.status.code(), Some(1), "{operand} {mode}");
            let lines: Vec<Value> = rows(&result, "findings")
                .iter()
                .filter(|row| row["ruleId"] == "waste.unwrap-expect")
                .map(|row| row["line"].clone())
                .collect();
            assert_eq!(lines, [4], "{operand} {mode}");
        }
    }
    // A piped patch carries no earlier version, so only the changed line may be reported.
    let diff = Command::new("git")
        .current_dir(root)
        .arg("diff")
        .output()
        .expect("git diff");
    let patch = String::from_utf8(diff.stdout).expect("patch text");
    for command in ["hook", "analyse"] {
        for operand in ["src/lib.rs", "linked", "linked/lib.rs", "linked.rs"] {
            let line = format!("{command} {operand} --diff - --no-config --format json");
            let result = run_with_stdin(root, &line.split(' ').collect::<Vec<_>>(), &patch);
            let lines: Vec<Value> = rows(&result, "findings")
                .iter()
                .filter(|row| row["ruleId"] == "waste.unwrap-expect")
                .map(|row| row["line"].clone())
                .collect();
            assert_eq!(lines, [4], "{operand} on {command}");
        }
    }
    // A new tracked alias has no old code of its own, even if its target already existed at HEAD.
    symlink("src/lib.rs", root.join("added.rs")).expect("new file link");
    assert!(Command::new("git")
        .current_dir(root)
        .args(["add", "added.rs"])
        .status()
        .unwrap()
        .success());
    let staged = run(
        root,
        "hook added.rs --diff staged --diff-git-unsafe --no-config --fail-on-new",
    );
    assert_eq!(staged.status.code(), Some(1), "{staged:?}");
    assert!(rows(&staged, "findings")
        .iter()
        .any(|row| row["ruleId"] == "waste.unwrap-expect" && row["line"] == 2));
    // Retargeting an existing link compares the old target at HEAD to the new target.
    fs::remove_file(root.join("linked.rs")).expect("old link");
    symlink("src/other.rs", root.join("linked.rs")).expect("retargeted link");
    let retargeted = run(
        root,
        "hook linked.rs --diff HEAD --diff-git-unsafe --no-config --fail-on-new",
    );
    assert_eq!(retargeted.status.code(), Some(1), "{retargeted:?}");
    let lines: Vec<_> = rows(&retargeted, "findings")
        .into_iter()
        .filter(|row| row["ruleId"] == "waste.unwrap-expect")
        .map(|row| row["line"].clone())
        .collect();
    assert_eq!(lines, [4]);
}

/// Neither Git nor a patch shows the changes behind a link that leaves the project, so the run must not pass with nothing checked.
/// A clean stdin patch still exits 0, and a full scan still reads a linked file but refuses a linked directory it does not scan.
/// A linked file that config ignores or Gruff does not support leaves no gap, so it must not fail the run.
#[cfg(unix)]
#[test]
fn links_leaving_the_project_never_pass_unchecked() {
    use std::os::unix::fs::symlink;

    let project = unwrap_project();
    let root = project.path();
    let outside = tempdir().expect("outside");
    fs::write(outside.path().join("util.rs"), UNWRAP_SOURCE).expect("outside source");
    symlink(outside.path(), root.join("linked")).expect("directory link");
    symlink(outside.path().join("util.rs"), root.join("linked.rs")).expect("file link");
    commit_all(root);
    let patch = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n";
    fs::write(outside.path().join("notes.bin"), "x\n").expect("unsupported file");
    let ignoring = outside.path().join("ignore.yaml");
    fs::write(
        &ignoring,
        "schemaVersion: gruff-rs.config.v1\npaths:\n  ignore:\n    - \"linked/**\"\n",
    )
    .expect("config");
    for command in ["hook", "analyse"] {
        for arguments in [
            "linked/notes.bin --no-config".to_string(),
            format!("linked/util.rs --config {}", ignoring.display()),
            format!("linked --config {}", ignoring.display()),
        ] {
            let line = format!("{command} {arguments} --diff HEAD --diff-git-unsafe --format json");
            let result = run(root, &line);
            assert_eq!(result.status.code(), Some(0), "{line}: {result:?}");
        }
    }
    for command in ["hook", "analyse"] {
        for operand in ["linked", "linked/util.rs", "linked.rs"] {
            for (mode, stdin, status, expected) in [
                ("--diff HEAD --diff-git-unsafe", "", 2, "changed-region"),
                ("--diff -", patch, 2, "changed-region"),
                ("--diff -", "", 0, ""),
            ] {
                // Discovery refuses the directory itself, before any diff is applied.
                let (status, expected) = match operand {
                    "linked" => (2, "target-error"),
                    _ => (status, expected),
                };
                let line = format!("{command} {operand} {mode} --no-config --format json");
                let result = run_with_stdin(root, &line.split(' ').collect::<Vec<_>>(), stdin);
                assert_eq!(result.status.code(), Some(status), "{line}: {result:?}");
                let types: Vec<Value> = rows(&result, "diagnostics")
                    .iter()
                    .map(|row| row["type"].clone())
                    .collect();
                let wanted: Vec<_> = [expected]
                    .into_iter()
                    .filter(|kind| !kind.is_empty())
                    .collect();
                assert_eq!(types, wanted, "{line}");
                assert!(rows(&result, "findings").is_empty(), "{line}");
            }
        }
        let options = "--no-config --format json --fail-on none";
        let folder = run(root, &format!("{command} linked {options}"));
        assert_eq!(folder.status.code(), Some(2), "{folder:?}");
        assert_eq!(rows(&folder, "diagnostics")[0]["type"], "target-error");
        let file = run(root, &format!("{command} linked.rs {options}"));
        assert_eq!(file.status.code(), Some(0), "{file:?}");
        assert!(!rows(&file, "findings").is_empty());
    }
}

/// Both the directory and explicit operand must select `:notes.rs` and match the prior finding there.
/// Checking the file count distinguishes a matched finding from a scan that silently skipped the file.
#[cfg(unix)]
#[test]
fn hook_diff_exports_literal_paths() {
    let project = unwrap_project();
    let root = project.path();
    let path = root.join(":notes.rs");
    fs::write(&path, UNWRAP_SOURCE).expect("literal path");
    fs::write(root.join("notes.rs"), "pub fn other() {}\n").expect("plain path");
    commit_all(root);
    fs::write(&path, format!("{UNWRAP_SOURCE}\n")).expect("edit");
    for operand in [".", ":notes.rs"] {
        let result = run(
            root,
            &format!("hook {operand} --diff HEAD --diff-git-unsafe --no-config --fail-on-new"),
        );
        assert_eq!(result.status.code(), Some(0), "{result:?}");
        let report: Value = serde_json::from_slice(&result.stdout).expect("hook report");
        assert_eq!(report["run"]["analysedFiles"], 1, "{operand}");
        assert!(rows(&result, "findings").is_empty());
    }
}

/// A project with its own `.gitignore` can keep sources in a folder called `build`. Their old findings must match in the Git base too.
/// The two names cover both ways the hook narrows that base, because `tests.rs` also brings its neighbours.
#[test]
fn hook_diff_applies_ignore_rules_to_the_git_base() {
    for name in ["blob.rs", "tests.rs"] {
        let project = unwrap_project();
        let root = project.path();
        fs::write(root.join(".gitignore"), "/target\n").expect("ignore rules");
        fs::create_dir_all(root.join("src/build")).expect("source folder");
        let path = root.join("src/build").join(name);
        fs::write(&path, UNWRAP_SOURCE).expect("source");
        commit_all(root);
        fs::write(&path, format!("{UNWRAP_SOURCE}\n")).expect("blank line");
        let result = run(root, "hook . --diff HEAD --diff-git-unsafe --no-config");
        assert_eq!(result.status.code(), Some(0), "{result:?}");
        assert!(rows(&result, "findings").is_empty(), "{name}: {result:?}");
    }
}

/// Git describes an unresolved merge without ordinary hunks, so the hook must check the whole file instead of nothing.
#[test]
fn hook_diff_checks_files_with_merge_conflicts() {
    let project = unwrap_project();
    let root = project.path();
    let path = root.join("src/lib.rs");
    let edit = |name: &str| fs::write(&path, UNWRAP_SOURCE.replace("old", name)).expect("edit");
    let git = |command: &str| {
        let mut process = Command::new("git");
        process.current_dir(root).args(command.split(' '));
        process.output().expect("run git")
    };
    commit_all(root);
    edit("theirs");
    git("stash -q");
    edit("ours");
    commit_all(root);
    assert_eq!(git("stash pop -q").status.code(), Some(1), "conflict");
    edit("merged");
    let result = run(root, "hook . --diff unstaged --diff-git-unsafe --no-config");
    let findings = rows(&result, "findings");
    assert!(
        findings.iter().any(|row| row["symbol"] == "merged"),
        "{result:?}"
    );
}

/// An unchanged parent can prove a helper is test-only without adding to the analysed file count.
/// A second parent that uses it in production must keep the unwrap warning.
#[test]
fn hook_diff_keeps_external_test_ownership_without_scanning_the_parent() {
    for production_owner in [
        None,
        Some("mod tests;"),
        Some("#[cfg_attr(test, allow(dead_code))]\nmod tests;"),
    ] {
        let project = unwrap_project();
        let root = project.path();
        fs::write(root.join("src/lib.rs"), "#[cfg(test)]\nmod tests;\n").expect("parent");
        if let Some(declaration) = production_owner {
            fs::write(
                root.join("src/main.rs"),
                format!("{declaration}\nfn main() {{}}\n"),
            )
            .expect("other owner");
        }
        let path = root.join("src/tests.rs");
        fs::write(&path, "fn setup() {}\n").expect("original");
        commit_all(root);
        fs::write(&path, "fn setup(v: Option<i32>) { v.unwrap(); }\n").expect("edit");
        let result = run(root, "hook . --diff HEAD --diff-git-unsafe --no-config");
        let report: Value = serde_json::from_slice(&result.stdout).expect("hook report");
        assert_eq!(report["run"]["analysedFiles"], 1);
        assert_eq!(
            rows(&result, "findings")
                .iter()
                .any(|row| row["ruleId"] == "waste.unwrap-expect"),
            production_owner.is_some(),
            "{production_owner:?}"
        );
    }
}

/// A sibling can compile the same helper in production under a different module name.
/// Only an override pointing at tests.rs should cancel the test-only exemption.
#[test]
fn hook_diff_checks_path_overrides_before_exempting_tests() {
    let project = unwrap_project();
    let root = project.path();
    fs::write(
        root.join("src/lib.rs"),
        "mod production;\n#[cfg(test)]\nmod tests;\n",
    )
    .unwrap();
    fs::write(
        root.join("src/production.rs"),
        "#[path = \"tests.rs\"] mod shared;\n",
    )
    .unwrap();
    fs::write(root.join("src/other.rs"), "fn other() {}\n").unwrap();
    let child = root.join("src/tests.rs");
    fs::write(&child, "fn helper() {}\n").unwrap();
    commit_all(root);
    fs::write(child, "fn helper(v: Option<u8>) { v.unwrap(); }\n").unwrap();
    let hook = "hook . --diff HEAD --diff-git-unsafe --no-config";
    let result = run(root, hook);
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["run"]["analysedFiles"], 1);
    assert!(rows(&result, "findings")
        .iter()
        .any(|row| { row["ruleId"] == "waste.unwrap-expect" && row["file"] == "src/tests.rs" }));
    fs::write(
        root.join("src/production.rs"),
        "#[path = \"other.rs\"] mod shared;\n",
    )
    .unwrap();
    let unrelated = run(root, hook);
    assert_eq!(unrelated.status.code(), Some(0));
    assert!(!rows(&unrelated, "findings")
        .iter()
        .any(|row| row["ruleId"] == "waste.unwrap-expect"));
}

/// An operand can exclude a production owner outside the directory containing tests.rs.
#[test]
fn hook_diff_keeps_unwraps_when_the_original_selection_is_partial() {
    let project = unwrap_project();
    let root = project.path();
    fs::create_dir(root.join("src/a")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "mod a;\n#[path = \"a/tests.rs\"] pub mod production;\n",
    )
    .unwrap();
    fs::write(root.join("src/a/mod.rs"), "#[cfg(test)] mod tests;\n").unwrap();
    let child = root.join("src/a/tests.rs");
    fs::write(&child, "fn helper() {}\n").unwrap();
    commit_all(root);
    fs::write(child, "fn helper(v: Option<u8>) { v.unwrap(); }\n").unwrap();
    let output = run(root, "hook src/a --diff HEAD --diff-git-unsafe --no-config");
    assert!(rows(&output, "findings")
        .iter()
        .any(|row| { row["ruleId"] == "waste.unwrap-expect" && row["file"] == "src/a/tests.rs" }));
}

/// Switching a module from test-only to production makes its existing unwrap new to a directory scan.
/// A caller naming the file explicitly already saw that warning in the base.
#[test]
fn hook_diff_preserves_test_module_origin_in_the_base() {
    let project = unwrap_project();
    let root = project.path();
    fs::write(
        root.join(".gruff-rs.yaml"),
        "schemaVersion: gruff-rs.config.v1\nrules:\n  select: [waste.unwrap-expect]\n",
    )
    .unwrap();
    let parent = root.join("src/lib.rs");
    let child = root.join("src/tests.rs");
    let sibling = root.join("src/production.rs");
    let test_only = "mod production;\n#[cfg(test)]\nmod tests;\n";
    fs::write(&parent, test_only).unwrap();
    fs::write(&sibling, "").unwrap();
    fs::write(root.join("src/mock.rs"), "").unwrap();
    fs::write(&child, UNWRAP_SOURCE).unwrap();
    commit_all(root);
    fs::write(&parent, "mod production;\nmod tests;\n").unwrap();
    fs::write(child, format!("{UNWRAP_SOURCE}\n")).unwrap();
    let flags = "--diff HEAD --diff-git-unsafe --fail-on-new";
    let directory = run(root, &format!("hook . {flags}"));
    let findings = rows(&directory, "findings");
    assert_eq!(directory.status.code(), Some(1), "{findings:?}");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["ruleId"], "waste.unwrap-expect");
    assert_eq!(findings[0]["baselineStatus"], "new");
    let explicit = run(root, &format!("hook src/tests.rs {flags}"));
    assert_eq!(explicit.status.code(), Some(0));
    assert!(rows(&explicit, "findings").is_empty());

    // The unchanged lib.rs must still prove test-only ownership in the base when a sibling starts using the file.
    fs::write(parent, test_only).unwrap();
    fs::write(
        sibling,
        "#[cfg_attr(test, path = \"mock.rs\")]\n#[cfg_attr(not(test), path = \"./tests.rs\")]\nmod shared;\n",
    )
    .unwrap();
    let shared = run(root, &format!("hook src {flags}"));
    assert_eq!(shared.status.code(), Some(1));
    let findings = rows(&shared, "findings");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["file"], "src/tests.rs");
    assert_eq!(findings[0]["baselineStatus"], "new");
}

/// An explicit ref must exist even if the spelling is also a built-in mode.
#[test]
fn analyse_explicit_base_names_are_never_modes() {
    let project = unwrap_project();
    commit_all(project.path());
    for name in ["staged", "unstaged", "working-tree"] {
        let result = run(
            project.path(),
            &format!("analyse . --format json --no-config --diff-base {name} --diff-git-unsafe"),
        );
        assert_eq!(result.status.code(), Some(2), "{name}");
        assert_eq!(rows(&result, "diagnostics")[0]["type"], "changed-region");
    }
}

/// Even on a clean tree, a branch and a remote shorthand cannot share the size comparison name.
#[test]
fn hook_size_comparison_refuses_ambiguous_remote_head() {
    let project = unwrap_project();
    let root = project.path();
    commit_all(root);
    for args in [
        &["branch", "example"][..],
        &[
            "symbolic-ref",
            "refs/remotes/example/HEAD",
            "refs/heads/example",
        ][..],
    ] {
        let output = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .expect("test refs");
        assert!(output.status.success(), "{output:?}");
    }
    let result = run(
        root,
        "hook . --diff example --diff-git-unsafe --no-config --report-size-crossings",
    );
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(rows(&result, "diagnostics")[0]["type"], "changed-region");
    assert!(String::from_utf8_lossy(&result.stdout).contains("ambiguous size comparison ref"));
}

/// A range or conflicting baseline is an invalid size selector even if Git cannot resolve the named commits.
#[test]
fn hook_size_comparison_rejects_ranges_before_lookup() {
    let project = unwrap_project();
    for range in [
        "HEAD~1..HEAD",
        "HEAD...topic",
        "HEAD^!",
        "HEAD^@",
        "HEAD^-",
        "HEAD^-1",
        "HEAD^-12",
    ] {
        let result = run(
            project.path(),
            &format!("hook . --diff {range} --diff-git-unsafe --no-config --report-size-crossings"),
        );
        assert_eq!(result.status.code(), Some(2));
        assert!(rows(&result, "findings").is_empty());
        assert_eq!(rows(&result, "diagnostics")[0]["type"], "usage-error");
    }
    let conflict = run(
        project.path(),
        "hook . --diff HEAD --baseline missing.json --diff-git-unsafe --no-config --report-size-crossings",
    );
    assert_eq!(conflict.status.code(), Some(2));
    assert!(rows(&conflict, "findings").is_empty());
    assert_eq!(rows(&conflict, "diagnostics")[0]["type"], "usage-error");

    // An unrelated non-portable filename must not fail a zero-match stdin diff scan.
    #[cfg(unix)]
    {
        fs::write(project.path().join("src/bad\\name.rs"), "pub fn x() {}\n").expect("write");
        let zero = run_with_stdin(
            project.path(),
            &[
                "hook",
                "--no-config",
                "--diff",
                "-",
                "--format",
                "json",
                "src",
            ],
            "",
        );
        assert_eq!(zero.status.code(), Some(0));
        assert!(rows(&zero, "diagnostics").is_empty());
    }
}

/// Leading blank lines exceed the scan budget on one side at a time. Both measurements must be available.
#[test]
fn hook_diff_size_comparison_requires_both_measurements() {
    let project = unwrap_project();
    let root = project.path();
    let path = root.join("src/lib.rs");
    let body = "    value += 1;\n".repeat(80);
    let source = format!("/// Grow.\npub fn grow(mut value: i32) -> i32 {{\n{body}    value\n}}\n");
    fs::write(&path, format!("{}{source}", "\n".repeat(40))).expect("over budget");
    commit_all(root);
    fs::write(path, source).expect("within budget");
    let result = run(root, "hook . --diff working-tree --diff-git-unsafe --no-config --report-size-crossings --deep-scan-budget 100:100000");
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("prior function sizes"));

    let project = unwrap_project();
    let root = project.path();
    commit_all(root);
    fs::write(
        root.join("src/lib.rs"),
        format!("{}{UNWRAP_SOURCE}", "\n".repeat(110)),
    )
    .expect("over budget");
    let result = run(root, "hook . --diff working-tree --diff-git-unsafe --no-config --report-size-crossings --deep-scan-budget 100:100000");
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("current function sizes"));
    assert!(rows(&result, "findings").is_empty());
}

/// An applied baseline cannot exempt a secret from `hook --fail-on-new`, because no baseline can review one.
///
/// The baseline reviews every ordinary finding, so only the `notEligible` sensitive-data finding is left to block.
#[test]
fn hook_baseline_fail_on_new_blocks_a_sensitive_finding_no_baseline_can_review() {
    let project = unwrap_project();
    let root = project.path();
    // The sample key is assembled at run time so this file holds no contiguous key literal.
    let key = ["AKIA", "QQZZRSTVZZZZWWWW"].concat();
    let keys = format!("/// Sample.\npub const AWS_ACCESS_KEY_ID: &str = \"{key}\";\n");
    fs::write(root.join("src/keys.rs"), keys).expect("keys");
    let generate = "analyse --no-config --generate-baseline base.json --format json --fail-on none";
    assert_eq!(run(root, generate).status.code(), Some(0));

    // Without the new-only gate, the default `--fail-on none` lets the same run pass.
    let ungated = run(root, "hook --no-config --baseline base.json");
    assert_eq!(ungated.status.code(), Some(0));

    let gated = run(root, "hook --no-config --baseline base.json --fail-on-new");
    assert_eq!(gated.status.code(), Some(1));
    let findings = rows(&gated, "findings");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["ruleId"], "sensitive-data.aws-access-key");
    assert_eq!(findings[0]["baselineStatus"], "notEligible");
}

/// Returns unit after checking hook severity, retained findings and the opt-in diagnostic exit.
#[test]
fn hook_reports_scope_notices_as_info_and_budget_limits_as_warnings() {
    let project = unwrap_project();
    let root = project.path();
    fs::write(root.join("src/other.rs"), "/// Other.\npub fn other() {}\n").expect("other");
    let cases = [
        (
            "hook --format json src/lib.rs --no-config",
            "partial-context-rule-suppressed",
            "info",
        ),
        (
            "hook src/lib.rs --no-config --changed-ranges 2-2 --changed-scope hunk",
            "patch-filter",
            "info",
        ),
        (
            "hook src/lib.rs --no-config --deep-scan-budget 1:10",
            "bounded-deep-scan",
            "warning",
        ),
    ];
    for (command, kind, severity) in cases {
        let output = run(root, command);
        assert_eq!(output.status.code(), Some(0), "{command}");
        let diagnostics = rows(&output, "diagnostics");
        assert!(
            diagnostics
                .iter()
                .any(|row| row["type"] == kind && row["severity"] == severity),
            "{command}: {diagnostics:?}"
        );
        let findings = rows(&output, "findings");
        if severity == "info" {
            assert!(!findings.is_empty(), "{command}");
        }

        let gated = run(root, &format!("{command} --fail-on-diagnostics"));
        assert_eq!(gated.status.code(), Some(1), "{command}");
        assert_eq!(rows(&gated, "diagnostics"), diagnostics);
        assert_eq!(rows(&gated, "findings"), findings);
    }
}

/// `analyse --min-confidence` keeps lower-confidence findings in the report but out of the exit gate.
///
/// `waste.unwrap-expect` publishes medium confidence, so `--fail-on advisory` alone exits 1 and adding `--min-confidence high` exits 0.
#[test]
fn analyse_min_confidence_keeps_lower_confidence_findings_out_of_the_exit_gate() {
    let project = unwrap_project();
    let root = project.path();
    let gate =
        "analyse --no-config --include-rule waste.unwrap-expect --format json --fail-on advisory";

    let without_floor = run(root, gate);
    assert_eq!(without_floor.status.code(), Some(1));
    let findings = rows(&without_floor, "findings");
    assert_eq!(findings[0]["ruleId"], "waste.unwrap-expect");
    // The floor below only proves the gate while this rule stays under high confidence.
    assert_eq!(findings[0]["confidence"], "medium", "{findings:?}");

    let with_floor = run(root, &format!("{gate} --min-confidence high"));
    assert_eq!(with_floor.status.code(), Some(0));
    let kept = rows(&with_floor, "findings");
    assert_eq!(kept.len(), 1, "the floor gates without hiding: {kept:?}");
}

/// Pipe `stdin_text` into `gruff-rs` invoked in `cwd` with `args`.
/// Returns the completed process output (status, stdout, stderr).
fn run_with_stdin(cwd: &Path, args: &[&str], stdin_text: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_gruff-rs"))
        .current_dir(cwd)
        .arg("--no-interaction")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gruff-rs");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin_text.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait gruff-rs")
}

/// Zero-match `hook <dir> --diff -` runs skip unrelated syntax-broken files with exit 0 and zero diagnostics; malformed stdin exits 2.
/// Returns unit after asserting unscoped control, empty/deletion/out-of-directory patches, and malformed stdin refusal.
#[test]
fn hook_dir_diff_stdin_skips_broken_file_on_zero_match_and_refuses_malformed() {
    let dir = tempdir().expect("tempdir");
    let root = dir.path();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.toml");
    fs::create_dir_all(root.join("pkg")).expect("pkg");
    fs::create_dir_all(root.join("other")).expect("other");
    fs::write(root.join("pkg/README.md"), "# Probe\n").expect("readme");
    fs::write(
        root.join("pkg/clean.rs"),
        "//! Clean.\n/// Clean value.\npub const CLEAN: i32 = 1;\n",
    )
    .expect("clean");
    fs::write(root.join("pkg/broken.rs"), "pub fn broken( {\n").expect("broken");
    fs::write(
        root.join("other/outside.rs"),
        "//! Outside.\npub fn outside() -> i32 { 1 }\n",
    )
    .expect("outside");

    // Unscoped hook must fail closed on pkg/broken.rs so zero-match passes prove parsing was skipped.
    let unscoped = run(root, "hook --no-config --format json pkg");
    assert_eq!(unscoped.status.code(), Some(2));
    assert!(rows(&unscoped, "diagnostics")
        .iter()
        .any(|diag| diag["type"] == "parse-error" && diag["severity"] == "fatal"));

    let deletion_patch = concat!(
        "diff --git a/pkg/removed.rs b/pkg/removed.rs\n",
        "deleted file mode 100644\n",
        "--- a/pkg/removed.rs\n",
        "+++ /dev/null\n",
        "@@ -1 +0,0 @@\n",
        "-pub const REMOVED: i32 = 1;\n",
    );
    let outside_patch = concat!(
        "diff --git a/other/outside.rs b/other/outside.rs\n",
        "--- a/other/outside.rs\n",
        "+++ b/other/outside.rs\n",
        "@@ -2 +2 @@\n",
        "-pub fn outside() -> i32 { 1 }\n",
        "+pub fn outside() -> i32 { 2 }\n",
    );
    let hook_args = [
        "hook",
        "--no-config",
        "--diff",
        "-",
        "--format",
        "json",
        "--fail-on-diagnostics",
        "pkg",
    ];
    for (label, patch) in [
        ("empty", ""),
        ("deletion", deletion_patch),
        ("outside", outside_patch),
    ] {
        let output = run_with_stdin(root, &hook_args, patch);
        assert_eq!(output.status.code(), Some(0), "{label}: {output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).expect("hook json");
        assert_eq!(report["run"]["analysedFiles"], 0, "{label}: {report}");
        assert_eq!(rows(&output, "findings").len(), 0, "{label}");
        assert_eq!(rows(&output, "diagnostics").len(), 0, "{label}");
    }

    let malformed = run_with_stdin(
        root,
        &[
            "hook",
            "--no-config",
            "--diff",
            "-",
            "--format",
            "json",
            "pkg",
        ],
        "upstream patch unavailable\n",
    );
    assert_eq!(malformed.status.code(), Some(2));
    assert_eq!(rows(&malformed, "findings").len(), 0);
    let diags = rows(&malformed, "diagnostics");
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0]["type"], "changed-region");
    assert_eq!(diags[0]["severity"], "fatal");
}

/// Verifies quiet hook diagnostics, Git-mode discovery narrowing, and `--diff-git-unsafe` refusal through the compiled binary.
///
/// - Quiet hook runs where file-scope findings are dropped carry no `patch-filter` diagnostic under `--fail-on-diagnostics`.
/// - `hook <dir> --diff HEAD --diff-git-unsafe` narrows discovery before parsing so clean diffs skip unrelated broken files.
/// - Git-executing `--diff` modes without `--diff-git-unsafe` exit 2 on the compiled binary while `--diff -` needs no opt-in.
#[test]
fn hook_diff_quiet_diagnostics_git_narrowing_and_unsafe_opt_in_binary_regressions() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.toml");
    // Git-executing diff modes must exit 2 on the compiled binary when `--diff-git-unsafe` is omitted.
    for command in ["analyse --diff staged .", "hook --diff HEAD ."] {
        let out = run(dir.path(), command);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 without --diff-git-unsafe for {command:?}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--diff-git-unsafe"),
            "expected --diff-git-unsafe guidance for {command:?}"
        );
    }

    // An oversized file edited on a clean line drops `size.file-length` in hook mode and must emit zero `patch-filter` diagnostics.
    let mut big_source = String::from(
        "//! Oversized quiet fixture.\n\n/// Clean helper. Returns 1.\npub fn helper() -> i32 { 1 }\n\n/// Oversized body.\npub fn filler() {\n",
    );
    for _ in 0..1005 {
        big_source.push_str("    let _ = 0;\n");
    }
    big_source.push_str("}\n");
    fs::create_dir_all(dir.path().join("pkg")).expect("pkg dir");
    fs::write(dir.path().join("pkg/big.rs"), &big_source).expect("write big.rs");
    let clean_edit_patch = concat!(
        "diff --git a/pkg/big.rs b/pkg/big.rs\n",
        "--- a/pkg/big.rs\n",
        "+++ b/pkg/big.rs\n",
        "@@ -4,1 +4,1 @@\n",
        "-pub fn helper() -> i32 { 0 }\n",
        "+pub fn helper() -> i32 { 1 }\n",
    );
    let quiet_hook = run_with_stdin(
        dir.path(),
        &[
            "hook",
            "--no-config",
            "--diff",
            "-",
            "--format",
            "json",
            "--fail-on-diagnostics",
            "pkg",
        ],
        clean_edit_patch,
    );
    assert_eq!(
        quiet_hook.status.code(),
        Some(0),
        "quiet hook with dropped file-scope finding must exit 0 under --fail-on-diagnostics: stdout={}",
        String::from_utf8_lossy(&quiet_hook.stdout)
    );
    assert_eq!(rows(&quiet_hook, "findings").len(), 0);
    assert_eq!(rows(&quiet_hook, "diagnostics").len(), 0);

    // `hook <dir> --diff HEAD --diff-git-unsafe` must skip unrelated broken files when the Git diff selects nothing.
    let git_dir = tempdir().expect("git tempdir");
    fs::create_dir_all(git_dir.path().join("pkg")).expect("git pkg dir");
    fs::write(
        git_dir.path().join("pkg/clean.rs"),
        "//! Clean.\npub fn ok() -> i32 { 1 }\n",
    )
    .expect("write clean.rs");
    fs::write(git_dir.path().join("pkg/broken.rs"), "pub fn broken( {\n").expect("write broken.rs");
    commit_all(git_dir.path());
    let clean_git_hook = run(
        git_dir.path(),
        "hook --no-config --diff HEAD --diff-git-unsafe --format json --fail-on-diagnostics pkg",
    );
    assert_eq!(
        clean_git_hook.status.code(),
        Some(0),
        "clean Git hook must skip broken.rs: stdout={}",
        String::from_utf8_lossy(&clean_git_hook.stdout)
    );
    let git_payload: Value =
        serde_json::from_slice(&clean_git_hook.stdout).expect("parse git hook json");
    assert_eq!(git_payload["run"]["analysedFiles"], 0, "{git_payload}");
    assert_eq!(rows(&clean_git_hook, "findings").len(), 0, "{git_payload}");
    assert_eq!(
        rows(&clean_git_hook, "diagnostics").len(),
        0,
        "{git_payload}"
    );
}
