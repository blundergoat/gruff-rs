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
    assert!(parse_unified_diff("").lines_by_file.is_empty());
    assert!(!parse_unified_diff("").saw_hunk);
}

#[test]
pub(crate) fn diff_patch_parser_handles_quoted_paths_and_plus_content_lines() {
    let patch = concat!(
        "diff --git \"a/src/\\303\\251.rs\" \"b/src/\\303\\251.rs\"\n",
        "--- \"a/src/\\303\\251.rs\"\n",
        "+++ \"b/src/\\303\\251.rs\"\n",
        "@@ -1,2 +1,3 @@\n",
        " context\n",
        "+++ not a file header\n",
        "+added\n",
    );

    let parsed = parse_unified_diff(patch);

    assert_eq!(
        parsed.lines_by_file.get("src/é.rs"),
        Some(&BTreeSet::from([2, 3]))
    );
}

/// Pure rename-only headers without hunks select their destination whole-file and compute matching Git blob digests without executing Git.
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
    assert_eq!(
        crate::changed_region::nested_patch_root::git_blob_hex_digest(b""),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    assert_eq!(
        crate::changed_region::nested_patch_root::git_blob_hex_digest(b"hello\n"),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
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
        crate::diff::parse_diff_path("\"b/src/tab\\tname.rs\"\t2026-01-01 00:00:00 +0000"),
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
}
