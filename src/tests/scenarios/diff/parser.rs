//! Check how Git headers and hunks select files and lines before the analyser filters findings.
//! Include complete changes with no added lines so the parser can distinguish them from truncated input.

use super::*;

#[test]
pub(crate) fn diff_patch_parser_maps_new_side_lines_for_renames_crlf_and_deletions() {
    let patch = concat!(
        "diff --git a/src/old.rs b/src/new.rs\r\n",
        "similarity index 80%\r\n",
        "rename from src/old.rs\r\n",
        "rename to src/new.rs\r\n",
        "--- a/src/old.rs\r\n",
        "+++ b/src/new.rs\r\n",
        "@@ -1,3 +10,4 @@\r\n",
        " context\r\n",
        "-old\r\n",
        "+new\r\n",
        " keep\r\n",
        "+added\r\n",
        "diff --git a/src/delete.rs b/src/delete.rs\r\n",
        "--- a/src/delete.rs\r\n",
        "+++ b/src/delete.rs\r\n",
        "@@ -4,2 +4,0 @@\r\n",
        "-old\r\n",
        "-old\r\n",
        "diff --git a/bin.dat b/bin.dat\r\n",
        "Binary files a/bin.dat and b/bin.dat differ\r\n",
    );

    let parsed = parse_unified_diff(patch);

    assert_eq!(
        parsed.lines_by_file.get("src/new.rs"),
        Some(&BTreeSet::from([11, 13]))
    );
    assert!(parsed.saw_hunk);
    assert_eq!(
        parsed.lines_by_file.get("src/delete.rs"),
        Some(&BTreeSet::new())
    );
    assert!(!parsed.lines_by_file.contains_key("bin.dat"));
    assert!(parsed.whole_files.contains("bin.dat"));
    let deleted = "diff --git a/removed.rs b/removed.rs\ndeleted file mode 100644\nBinary files a/removed.rs and /dev/null differ\n";
    assert!(parse_unified_diff(deleted).changed_files().is_empty());
    assert!(parse_unified_diff("").lines_by_file.is_empty());
    assert!(!parse_unified_diff("").saw_hunk);
}

#[test]
pub(crate) fn diff_patch_parser_handles_quoted_paths_and_plus_content_lines() {
    let patch = concat!(
        "diff --git \"a/src/\\303\\251.rs\" \"b/src/\\303\\251.rs\"\n",
        "--- \"a/src/\\303\\251.rs\"\n",
        "+++ \"b/src/\\303\\251.rs\"\n",
        "@@ -1,1 +1,3 @@\n",
        " context\n",
        "+++ not a file header\n",
        "+added\n",
    );

    let parsed = parse_unified_diff(patch);

    assert!(!parsed.saw_malformed_hunk && !parsed.saw_incomplete_section);
    assert_eq!(
        parsed.lines_by_file.get("src/é.rs"),
        Some(&BTreeSet::from([2, 3]))
    );
}

/// A metadata pair must supply both values within a single section.
#[test]
fn diff_patch_parser_requires_complete_metadata() {
    for metadata in [
        "rename to new.rs",
        "copy from old.rs\nrename to new.rs",
        "rename from \nrename to new.rs",
        "copy from old.rs\ncopy to ",
        "rename from old.rs\nnew mode 100755",
        "old mode \nnew mode 100755",
        "old mode 100644\nnew mode ",
    ] {
        let patch = format!("diff --git a/old.rs b/new.rs\n{metadata}\n");
        assert!(
            parse_unified_diff(&patch).saw_incomplete_section,
            "{metadata}"
        );
    }
    assert!(parse_unified_diff("diff --git broken\nnew file mode 100644\n").saw_incomplete_section);
}

/// A missing hunk is valid for an empty addition or deletion only when the zero ID is on the absent side.
/// A binary marker can also account for missing text. Returns unit.
#[test]
fn diff_patch_parser_checks_one_sided_blob_changes() {
    for invalid in [
        "deleted file mode 100644\nindex 473a0f4..0",
        "new file mode 100644\nindex 0000000..e69de29 junk",
        "new file mode 100644\nindex 0000000..e69de29 100649",
        "new file mode 100644\ndeleted file mode 100644\nindex 0000000..e69de29",
    ] {
        let patch = format!("diff --git a/f b/f\n{invalid}");
        assert!(
            parse_unified_diff(&patch).saw_incomplete_section,
            "{invalid}"
        );
    }
    for (mode, index) in [("new", "0000000..1234567"), ("deleted", "1234567..0000000")] {
        let patch = format!("diff --git a/f b/f\n{mode} file mode 100644\nindex {index}\n");
        assert!(parse_unified_diff(&patch).saw_incomplete_section);
        let reversed = if mode == "new" {
            "e69de29..0000000"
        } else {
            "0000000..e69de29"
        };
        for invalid in [reversed, "1234567..1234567"] {
            assert!(parse_unified_diff(&patch.replace(index, invalid)).saw_incomplete_section);
        }
        for empty in ["e69de29", "473a0f4"] {
            assert!(!parse_unified_diff(&patch.replace("1234567", empty)).saw_incomplete_section);
            // A second index cannot supply the missing content promised by the first.
            let repeated = format!("{patch}index {}\n", index.replace("1234567", empty));
            assert!(parse_unified_diff(&repeated).saw_incomplete_section);
        }
        assert!(
            !parse_unified_diff(&format!("{patch}Binary files a/f and b/f differ\n"))
                .saw_incomplete_section
        );
    }
}

/// Require a complete forward block and, when present, a complete reverse block.
#[test]
fn binary_patch_needs_encoded_data() {
    let header = "diff --git a/f b/f\nGIT binary patch\n";
    let block = "literal 3\nKcmZQzVg>*J3IGNG\n\n";
    for tail in ["", "literal 3\n", "literal 3\nKcmZQzVg>*J3IGNG\n"] {
        assert!(parse_unified_diff(&format!("{header}{tail}")).saw_incomplete_section);
    }
    let complete = format!("{header}{block}");
    assert!(!parse_unified_diff(&complete).saw_incomplete_section);
    assert!(parse_unified_diff(&format!("{complete}delta 3\n")).saw_incomplete_section);
    assert!(!parse_unified_diff(&format!("{complete}{block}")).saw_incomplete_section);
}

/// In a no-prefix diff a leading a/ or b/ belongs to the path. Rename metadata always names literal paths.
#[test]
fn diff_patch_parser_preserves_literal_git_paths() {
    for path in ["a/lib.rs", "b/lib.rs", "b/my dir/lib.rs", "src/foo.rs "] {
        for (old, new) in [("a/", "b/"), ("", "")] {
            let patch = format!("diff --git {old}{path} {new}{path}\n--- {old}{path}\n+++ {new}{path}\n@@ -1 +1 @@\n-a\n+b\n");
            let parsed = parse_unified_diff(&patch);
            assert_eq!(
                parsed.all_git_paths,
                BTreeSet::from([path.to_string()]),
                "{patch}"
            );
            assert_eq!(parsed.changed_files(), parsed.all_git_paths);
        }
    }
    for kind in ["copy", "rename"] {
        let patch =
            format!("diff --git a/old.rs b/ new.rs\n{kind} from old.rs\n{kind} to  new.rs\n");
        assert!(parse_unified_diff(&patch).whole_files.contains(" new.rs"));
        for (old, new) in [("a/", "b/"), ("", "")] {
            let patch = format!("diff --git {old}a/file.rs {new}b/file.rs\n{kind} from a/file.rs\n{kind} to b/file.rs\n--- {old}a/file.rs\n+++ {new}b/file.rs\n@@ -1 +1 @@\n-old\n+new\n");
            let parsed = parse_unified_diff(&patch);
            assert_eq!(parsed.changed_files(), BTreeSet::from(["b/file.rs".into()]));
            assert_eq!(parsed.lines_by_file["b/file.rs"], BTreeSet::from([1]));
        }
    }
}

/// Both sides of a mode change are mandatory. Empty hunk sides alone can start at zero.
#[test]
fn patch_requires_paired_modes_and_valid_start_lines() {
    let header = "diff --git a/f b/f\n";
    let pair = "old mode 100644\nnew mode 100755\n";
    for line in ["old mode 100644", "new mode 100755"] {
        for prefix in ["", pair] {
            let patch = format!("{header}{prefix}{line}\n");
            assert!(parse_unified_diff(&patch).saw_incomplete_section, "{patch}");
        }
    }
    let valid = parse_unified_diff(&format!("{header}{pair}"));
    assert!(!valid.saw_incomplete_section && valid.changed_files().contains("f"));
    for range in ["-0 +1", "-1 +0", "-0,1 +0,1"] {
        let patch = format!("--- a/f\n+++ b/f\n@@ {range} @@\n-a\n+b\n");
        assert!(parse_unified_diff(&patch).saw_malformed_hunk);
    }
    assert!(!parse_unified_diff("--- a/f\n+++ b/f\n@@ -0,0 +1 @@\n+b\n").saw_malformed_hunk);
}

/// Reject unrepresentable cursor positions before advancing through additions or context lines.
#[test]
fn diff_patch_parser_rejects_hunk_position_overflow() {
    for hunk in ["-0,0 +MAX @@\n+x", "-1 +MAX @@\n x"] {
        let patch =
            format!("--- a/f\n+++ b/f\n@@ {hunk}\n").replace("MAX", &usize::MAX.to_string());
        assert!(parse_unified_diff(&patch).saw_malformed_hunk);
    }
}

/// A pure rename selects the whole destination. Separately, the nested path check must reproduce Git's blob IDs without running Git.
#[test]
pub(crate) fn diff_patch_parser_selects_pure_renames_whole_file_and_computes_git_blob_ids() {
    let rename_only = concat!(
        "diff --git a/src/old.rs b/src/new.rs\n",
        "similarity index 100%\n",
        "rename from src/old.rs\n",
        "rename to src/new.rs\n",
    );
    let parsed = parse_unified_diff(rename_only);
    assert!(parsed.saw_git_header);
    assert!(parsed.saw_git_metadata_change);
    assert!(parsed.whole_files.contains("src/new.rs"));
    assert_eq!(
        parsed.changed_files(),
        BTreeSet::from(["src/new.rs".to_string()])
    );

    // Known Git object IDs for empty content and "hello\n".
    use crate::changed_region::nested_patch_root::git_blob_hex_digests;
    assert_eq!(
        git_blob_hex_digests(&b""[..], 0, false).unwrap()[0],
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    assert_eq!(
        git_blob_hex_digests(&b"hello\n"[..], 6, false).unwrap(),
        [
            "ce013625030ba8dba906f756967f9e9ca394464a",
            "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4",
        ]
    );
}

/// A CRLF pair can straddle two read buffers. A final bare CR is content, and binary data has no text fallback.
#[test]
fn normalized_blob_preserves_bytes_across_read_boundaries() {
    use crate::changed_region::nested_patch_root::git_blob_hex_digests;
    let prefix = "x".repeat(8191);
    let checkout = format!("{prefix}\r\nend\r");
    let stored = format!("{prefix}\nend\r");
    let len = stored.len() as u64;
    let expected = git_blob_hex_digests(stored.as_bytes(), len, false).unwrap();
    assert_eq!(
        git_blob_hex_digests(checkout.as_bytes(), len, true),
        Some(expected)
    );
    assert!(git_blob_hex_digests(&b"x\0\r\n"[..], 3, true).is_none());
}

/// Compare same-named files in a member and its repository. A file the scan ignores still shows where the patch starts.
#[test]
fn nested_patch_compares_every_file_it_names() {
    let repo = tempdir().expect("repo");
    let member = repo.path().join("member");
    fs::create_dir(repo.path().join(".git")).expect("git marker");
    fs::create_dir(&member).expect("member");
    fs::write(repo.path().join("lib.rs"), "root\n").expect("root source");
    fs::write(member.join("lib.rs"), "hello\n").expect("member source");
    fs::write(member.join("other.rs"), "hello\n").expect("ignored source");
    write_config(&member, "paths:\n  ignore: [other.rs]\n");
    let options = AnalysisOptions {
        diff: Some(DiffSelection::Patch {
            path: "change.patch".into(),
            scope: ChangedScope::Hunk,
        }),
        ..default_test_options()
    };
    let config = load_config(&member, &options).expect("load ignore policy");
    let files = discover_sources(&member, &options, &config).files;
    let matches_member = |patch: &str| {
        fs::write(member.join("change.patch"), patch).expect("patch");
        crate::changed_region::resolve_diff_filter(&member, &options, &files)
            .expect("valid patch")
            .expect("patch filter")
            .patch
            .changed_files()
            .contains("lib.rs")
    };
    let edit = "diff --git a/lib.rs b/lib.rs\nindex 1111111..ce01362\n--- a/lib.rs\n+++ b/lib.rs\n@@ -1 +1 @@\n-old\n+hello\n";
    assert!(matches_member(edit));
    assert!(matches_member(&edit.replace("ce01362", "2cf8d83")));
    // Git can store LF while checking out CRLF. A raw match still outranks a possible line-ending conversion.
    fs::write(member.join("lib.rs"), "hello\r\n").unwrap();
    assert!(matches_member(edit));
    assert!(matches_member(&edit.replace("ce01362", "2cf8d83")));
    fs::write(repo.path().join("lib.rs"), "hello\n").unwrap();
    assert!(!matches_member(edit));
    fs::write(member.join("lib.rs"), "hello\n").unwrap();
    fs::write(repo.path().join("lib.rs"), "hello\r\n").unwrap();
    assert!(matches_member(edit));
    fs::write(repo.path().join("lib.rs"), "root\n").unwrap();
    // Both edits come from one patch, so the ignored file's blob ID places the ambiguous `lib.rs` edit in the member too.
    let ignored = edit.replace("lib.rs", "other.rs");
    let ambiguous = edit.replace("index 1111111..ce01362\n", "");
    assert!(!matches_member(&ambiguous));
    assert!(matches_member(&format!("{ambiguous}{ignored}")));
    // An identical edit at both levels, such as a licence year, adds one match to each side and must not hide the member's own match.
    fs::write(repo.path().join("other.rs"), "hello\n").expect("root twin");
    assert!(matches_member(&format!("{edit}{ignored}")));
    fs::write(repo.path().join("lib.rs"), "hello\n").expect("same contents");
    assert!(!matches_member(edit), "ties belong to the repository root");
}

/// Identical CRLF checkouts can represent different Git blobs. A member-only rename breaks the ambiguity unless both copies match exactly.
#[test]
fn nested_patch_uses_destinations_when_both_crlf_matches_are_inferred() {
    let repo = tempdir().expect("repo");
    let member = repo.path().join("member");
    fs::create_dir(repo.path().join(".git")).expect("git marker");
    fs::create_dir(&member).expect("member");
    fs::write(repo.path().join(".gitattributes"), "*.rs -text\n").unwrap();
    fs::write(member.join(".gitattributes"), "*.rs text eol=crlf\n").unwrap();
    fs::write(member.join("new.rs"), "fn moved() {}\n").unwrap();
    let patch = concat!(
        "diff --git a/lib.rs b/lib.rs\nindex 1111111..ce01362\n--- a/lib.rs\n+++ b/lib.rs\n@@ -1 +1 @@\n-old\n+hello\n",
        "diff --git a/old.rs b/new.rs\nsimilarity index 100%\nrename from old.rs\nrename to new.rs\n",
    );
    fs::write(member.join("change.patch"), patch).unwrap();
    let options = AnalysisOptions {
        diff: Some(DiffSelection::Patch {
            path: "change.patch".into(),
            scope: ChangedScope::Hunk,
        }),
        ..default_test_options()
    };
    for text in ["hello\r\n", "hello\n"] {
        fs::write(repo.path().join("lib.rs"), text).unwrap();
        fs::write(member.join("lib.rs"), text).unwrap();
        let files = discover_sources(&member, &options, &Config::default()).files;
        let filter = crate::changed_region::resolve_diff_filter(&member, &options, &files)
            .unwrap()
            .unwrap();
        if text.contains('\r') {
            assert_eq!(
                filter.patch.changed_files(),
                BTreeSet::from(["lib.rs".into(), "new.rs".into()])
            );
        } else {
            assert!(
                filter.patch.changed_files().is_empty(),
                "exact ties favour the repository"
            );
        }
    }
}

/// A link at the repository root must not count as a second copy of the member's file.
#[cfg(unix)]
#[test]
fn nested_patch_ignores_linked_files_and_directories() {
    use std::os::unix::fs::symlink;

    let repo = tempdir().expect("repo");
    let member = repo.path().join("member");
    fs::create_dir(repo.path().join(".git")).expect("git marker");
    fs::create_dir_all(member.join("src")).expect("member");
    fs::write(member.join("src/lib.rs"), "hello\n").expect("source");
    fs::write(member.join("build.rs"), "hello\n").expect("build");
    symlink(member.join("src"), repo.path().join("src")).expect("directory link");
    symlink(member.join("build.rs"), repo.path().join("build.rs")).expect("file link");
    let options = AnalysisOptions {
        diff: Some(DiffSelection::Patch {
            path: "change.patch".into(),
            scope: ChangedScope::Hunk,
        }),
        ..default_test_options()
    };
    let files = discover_sources(&member, &options, &Config::default()).files;
    for path in ["src/lib.rs", "build.rs"] {
        let patch = format!("diff --git a/{path} b/{path}\nindex 1111111..ce01362\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+hello\n");
        fs::write(member.join("change.patch"), patch).expect("patch");
        let filter = crate::changed_region::resolve_diff_filter(&member, &options, &files)
            .expect("valid patch")
            .expect("patch filter");
        assert!(filter.patch.changed_files().contains(path), "{path}");
    }
}

/// Truncated sections, malformed `@@` hunk headers, unquoted space paths, and quoted tab+timestamp headers behave strictly.
#[test]
pub(crate) fn diff_patch_parser_rejects_malformed_hunks_and_handles_spaces_and_quoted_tabs() {
    let truncated = parse_unified_diff("--- a/src/lib.rs\n+++ b/src/lib.rs\n");
    assert!(truncated.saw_incomplete_section);
    assert!(truncated.changed_files().is_empty());

    let broken_hunk = parse_unified_diff("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ BROKEN @@\n+x\n");
    assert!(broken_hunk.saw_malformed_hunk);
    assert!(!broken_hunk.saw_hunk);

    let bad_count =
        parse_unified_diff("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,bad +1,bad @@\n+x\n");
    assert!(bad_count.saw_malformed_hunk);
    assert!(!bad_count.saw_hunk);

    let spaced = parse_unified_diff(concat!(
        "diff --git a/my dir/foo.rs b/my dir/foo.rs\n",
        "new file mode 100644\n",
    ));
    assert!(spaced.whole_files.contains("my dir/foo.rs"));
    assert!(spaced.all_git_paths.contains("my dir/foo.rs"));
    assert!(!spaced.all_git_paths.contains("my"));

    assert_eq!(
        crate::diff::parse_diff_path("\"b/src/tab\\tname.rs\"\t2026-01-01 00:00:00 +0000", false),
        Some("src/tab\tname.rs".to_string())
    );

    // Plain unified diff deletion followed by another file preserves the next file and still flags truncation on it.
    let plain_delete_then_edit = concat!(
        "--- a/src/gone.rs\n",
        "+++ /dev/null\n",
        "@@ -1,1 +0,0 @@\n",
        "-old\n",
        "--- a/src/next.rs\n",
        "+++ b/src/next.rs\n",
        "@@ -1,1 +1,1 @@\n",
        "-before\n",
        "+after\n",
    );
    let parsed_plain = parse_unified_diff(plain_delete_then_edit);
    assert!(!parsed_plain.saw_incomplete_section);
    assert_eq!(
        parsed_plain.lines_by_file.get("src/next.rs"),
        Some(&BTreeSet::from([1]))
    );
    let plain_delete_then_truncated = concat!(
        "--- a/src/gone.rs\n",
        "+++ /dev/null\n",
        "@@ -1,1 +0,0 @@\n",
        "-old\n",
        "--- a/src/next.rs\n",
        "+++ b/src/next.rs\n",
    );
    assert!(parse_unified_diff(plain_delete_then_truncated).saw_incomplete_section);

    // Truncated hunk bodies, orphaned @@ hunks, and unfinished rename-from sections must fail closed.
    let truncated_hunk =
        parse_unified_diff("--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,2 @@\n-old\n+new\n");
    assert!(truncated_hunk.saw_malformed_hunk);
    let orphaned_hunk = parse_unified_diff("@@ -1,1 +1,1 @@\n-old\n+new\n");
    assert!(orphaned_hunk.saw_malformed_hunk);
    let unfinished_rename =
        parse_unified_diff("diff --git a/src/a.rs b/src/b.rs\nrename from src/a.rs\n");
    assert!(unfinished_rename.saw_incomplete_section);

    // Truncated edited renames carrying distinct index blobs without ---/+++ must fail closed.
    let truncated_edited_rename = parse_unified_diff(concat!(
        "diff --git a/src/old.rs b/src/new.rs\n",
        "similarity index 81%\n",
        "rename from src/old.rs\n",
        "rename to src/new.rs\n",
        "index 1111111..2222222 100644\n",
    ));
    assert!(truncated_edited_rename.saw_incomplete_section);

    // Unmapped diff.mnemonicPrefix headers (i/, w/) are flagged (including space-bearing paths) while --no-prefix (w/, w/) stays valid.
    let mnemonic = parse_unified_diff("diff --git i/src/lib.rs w/src/lib.rs\n--- i/src/lib.rs\n+++ w/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n");
    assert!(mnemonic.saw_mnemonic_prefix);
    let spaced_mnemonic = parse_unified_diff("diff --git i/my dir/lib.rs w/my dir/lib.rs\n--- i/my dir/lib.rs\n+++ w/my dir/lib.rs\n@@ -1 +1 @@\n-a\n+b\n");
    assert!(spaced_mnemonic.saw_mnemonic_prefix);
    let no_prefix = parse_unified_diff(
        "diff --git w/lib.rs w/lib.rs\n--- w/lib.rs\n+++ w/lib.rs\n@@ -1 +1 @@\n-a\n+b\n",
    );
    assert!(!no_prefix.saw_mnemonic_prefix);

    // `git diff -R` swaps the prefixes. A new file becomes a deletion, and a rename keeps its metadata unprefixed.
    let mut reversed = vec![
        "diff --git i/new.rs c/new.rs\ndeleted file mode 100644\n--- i/new.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n".to_string(),
        "diff --git b/my new.rs a/my old.rs\nsimilarity index 100%\nrename from my new.rs\nrename to my old.rs\n".to_string(),
    ];
    for (old, new) in [
        ("b", "a"),
        ("w", "i"),
        ("w", "c"),
        ("w", "o"),
        ("i", "c"),
        ("2", "1"),
    ] {
        reversed.push(format!("diff --git {old}/lib.rs {new}/lib.rs\n--- {old}/lib.rs\n+++ {new}/lib.rs\n@@ -1 +1 @@\n-a\n+b\n"));
    }
    for patch in reversed {
        assert!(parse_unified_diff(&patch).saw_reversed_prefix, "{patch}");
    }
    // Real folders can share those letters. The move metadata names both in full, and an edit repeats one path.
    let literal_move = "diff --git b/my old.rs a/my new.rs\nsimilarity index 100%\nrename from b/my old.rs\nrename to a/my new.rs\n";
    let literal_edit = "diff --git b/my a/lib.rs b/my a/lib.rs\n--- b/my a/lib.rs\n+++ b/my a/lib.rs\n@@ -1 +1 @@\n-a\n+b\n";
    for (patch, file) in [
        (literal_move, "a/my new.rs"),
        (literal_edit, "b/my a/lib.rs"),
    ] {
        let parsed = parse_unified_diff(patch);
        assert!(
            !parsed.saw_reversed_prefix && parsed.changed_files().contains(file),
            "{patch}"
        );
    }

    // Truncated similarity <100%, surplus hunk lines, unpaired +++, truncated +++ /dev/null, empty +++ ./, and --- traversal must fail closed.
    let sim_truncated = parse_unified_diff(
        "diff --git a/src/old.rs b/src/new.rs\nsimilarity index 74%\nrename from src/old.rs\nrename to src/new.rs\n",
    );
    assert!(sim_truncated.saw_incomplete_section);
    let surplus_line = parse_unified_diff(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n+extra\n",
    );
    assert!(surplus_line.saw_malformed_hunk);
    let unpaired_plus = parse_unified_diff("+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n");
    assert!(unpaired_plus.saw_incomplete_section);
    let truncated_delete = parse_unified_diff(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ /dev/null\n",
    );
    assert!(truncated_delete.saw_incomplete_section);
    let empty_dest = parse_unified_diff(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ ./\n@@ -1 +1 @@\n-a\n+b\n",
    );
    assert!(empty_dest.saw_incomplete_section);
    let minus_traversal =
        parse_unified_diff("--- ../outside.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-a\n+b\n");
    assert!(minus_traversal.all_git_paths.contains("../outside.rs"));

    // Positive CRLF binary patch, empty new file, and strict rejections for base85 lengths, 3rd blocks, modes, and lone new-file mode.
    let crlf_binary = parse_unified_diff(
        "diff --git a/src/bin.rs b/src/bin.rs\r\nGIT binary patch\r\nliteral 0\r\nHcmV?d00001\r\n\r\n",
    );
    assert!(!crlf_binary.saw_incomplete_section && !crlf_binary.saw_malformed_hunk);
    assert!(crlf_binary.whole_files.contains("src/bin.rs"));

    let empty_new = parse_unified_diff(
        "diff --git a/src/empty.rs b/src/empty.rs\nnew file mode 100644\nindex 0000000..e69de29\n",
    );
    assert!(!empty_new.saw_incomplete_section);
    assert!(empty_new.whole_files.contains("src/empty.rs"));

    for malformed in [
        "diff --git a/src/bin.rs b/src/bin.rs\nGIT binary patch\nliteral 3\nKcmZQzVg>*J\n\n",
        "diff --git a/src/bin.rs b/src/bin.rs\nGIT binary patch\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\nliteral 0\nHcmV?d00001\n\n",
        "GIT binary patch\nliteral 0\nHcmV?d00001\n\n",
        "diff --git a/src/bin.rs b/src/bin.rs\nBinary files a/src/bin.rs\n",
        "diff --git a/src/lib.rs b/src/lib.rs\nold mode 100644\nnew mode invalid\n",
        "diff --git a/src/lib.rs b/src/lib.rs\nnew file mode 100649\nindex 0000000..e69de29\n",
        "diff --git a/src/lib.rs b/src/lib.rs\nnew file mode 100644\n",
    ] {
        let parsed = parse_unified_diff(malformed);
        assert!(
            parsed.saw_incomplete_section || parsed.saw_malformed_hunk,
            "expected malformed/incomplete rejection for: {malformed:?}"
        );
    }
}
