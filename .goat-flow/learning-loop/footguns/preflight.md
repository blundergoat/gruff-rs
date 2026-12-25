---
category: preflight
last_reviewed: 2026-12-20
---

## Footgun: Preflight Shows Only The Last 20 Lines Of A Failed Check

**Status:** active | **Created:** 2026-05-24 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Treat a failing preflight check's on-screen output as the tail of the evidence, never the whole of it. Re-run that one check unwrapped before triaging, and never infer a finding total from what preflight printed.
**Trigger phase:** VERIFY

`scripts/preflight-checks.sh` (search: `run_preflight_check`) pipes every failing check's combined output through `tail -20` before indenting it. The cap applies to every check, not just the dogfood scan, and it keeps the **last** 20 lines - the opposite end from what an unlucky reader assumes.

For the dogfood scan the ordering makes this worse than a plain cut. `analyse --format text` prints its header first (`Composite:` and the `Findings: N total · N error · N warning · N advisory` count line), then `Diagnostics:`, and the `Findings:` list **last**. Roughly a dozen non-finding lines sit above the list, so `tail -20` starts eating the header once a failing scan passes about fourteen findings: it keeps the bottom of the findings list and scrolls the composite score and the total count off the top. Past that point preflight output alone cannot tell you how many findings there are, and a real failure is usually well past it.

The non-obvious failure mode is misclassifying findings from incomplete data. On 2026-05-24 the preflight showed 20 findings; a triage classified all 20 as false positives and applied 20 exclusions; the next run showed a new set of 20 drawn from a deeper pool. The first triage looked complete but had seen 20 of 51.

**Symptoms:** fixing every visible finding produces another batch of similar size on the next run with no obvious source; no `Findings: N total` line appears in the preflight output at all; the visible findings are the alphabetically *last* ones by path, with the first file in the tree absent.

**Why it happens:** the cap lives in the shared check runner, so it is applied uniformly and knows nothing about which check produced the output or where that check's summary line sits within it.

**Evidence:** `scripts/preflight-checks.sh` (search: `tail -20`) is the single truncation site, inside the failure branch of `run_preflight_check`. `scripts/preflight-checks.sh` (search: `dogfood_scan`) is the whole check body: `bin/gruff-rs analyse . --format text --no-baseline`, gated by `minimumSeverity.analyse` in `.gruff-rs.yaml`. Measured on 2026-08-11 against a 10-finding scan: 22 lines of output, `tail -20` starting three lines in, so the header was already being clipped from the top while the count line still survived. Each further finding pushes the cut one line deeper into it.

**Prevention:** get the full picture by re-running the scan directly, from the repository root so cross-file dead-code signal stays authoritative:

```bash
bin/gruff-rs analyse . --format text --no-baseline 2>&1 \
  | grep -E "^- \[" | wc -l                       # total count
bin/gruff-rs analyse . --format text --no-baseline 2>&1 \
  | grep -E "^- \[" | sed -E 's/.*\] [^ ]+ ([^ ]+) -.*/\1/' | sort | uniq -c | sort -rn  # by rule
bin/gruff-rs analyse . --format text --no-baseline 2>&1 \
  | grep -E "^- \[" | sed -E 's/.*\] ([^:]+):.*/\1/' | sort | uniq -c | sort -rn         # by file
```

These run exactly what the check runs and emit every finding. Scanning a subpath such as `src` instead suppresses the cross-file dead-code rule and reports a different finding set than the gate.

Same caveat for the `summary` command: when triaging from `gruff-rs summary` output (the "Top file offenders" table), that's a top-10 of files - it does not enumerate every offender. Use the analyse-text invocation above to confirm whether unlisted files also have findings.

Resist the temptation to "fix the truncation" by widening the `tail` window: the cap is there to keep the preflight report readable across every check. The right move is to know when you need the full list and run the unwrapped command above.

## Footgun: Stale Target Binaries Can Invalidate CLI Proofs

**Status:** active | **Created:** 2026-06-11 | **Evidence:** ACTUAL_MEASURED

Cargo's debug and release `gruff-rs` binaries are local build artifacts,
not freshness-guaranteed project entrypoints. During the 2026-06-10 sibling
audit (local scratchpad notes, not retained), this checkout's release binary
was five days and nine commits behind HEAD and predated the `hook` subcommand
entirely. Directly timing that binary measured stale code.

The debug path can also stay stale after a test-only build. During 0.5.0 M01,
`cargo test accepted_abbreviations` compiled a test binary containing
`src/init.rs` (search: `acceptedAbbreviations controls which short names`), but
the next `cargo run -- init --stdout` reported a fresh dev target and executed
an older debug binary that omitted the new comment. The
`src/tests/config_and_selectors/init_command.rs` contract passed while the CLI
artifact remained byte-identical to the pre-change output. Running
`CARGO_INCREMENTAL=0 cargo run -v -- init --stdout` forced the normal binary to
compile and made the marker appear.

Mitigation: for behavior proofs, inspect Cargo's output for an actual compile
and sanity-check the runnable artifact for the changed marker. If Cargo reuses
a stale normal binary after a test build, use a separate non-incremental
fingerprint (`CARGO_INCREMENTAL=0 cargo run ...`) instead of trusting `Finished`
alone. Benchmark through `scripts/test-performance.sh`, or run
`cargo build --release` immediately before manually invoking
the release binary. Do not treat deleting Cargo's build directory as the durable fix;
the artifact can become stale again as soon as HEAD moves.

**2026-07-13 extension:** Cargo package verification can produce the same trap
without a test-only build. During M07, the debug binary's dependency file named only
the package-verification copy's 0.4.0 sources as inputs. Subsequent workspace `cargo
build` and `cargo run` both reported the dev target fresh and executed that
package-copy binary, so the new focused metadata scan falsely retained an old
permission finding while current unit tests passed. `CARGO_INCREMENTAL=0 cargo
run` rebuilt dep-info from the repository `src/` tree and the exact reproduction
became silent. `scripts/preflight-checks.sh` (search:
`focused_github_metadata_scan`) now uses that distinct fingerprint for the
security scan; keep it whenever `cargo package` and live-worktree analysis can
share one target directory and package version.

**2026-07-14 extension:** A test-only build reproduced the trap during the SQL
shape retune. `cargo test sql_dynamic_query` compiled the current
~~`src/built_in_rules/behavior_rules/tls_sql.rs` (search:
`normalise_sql_shape_text`)~~ (gruff-rs `4cd0f89`; the rule was deleted in 0.7.0) into the test harness, but the following `cargo
run` reused an older normal binary and falsely retained two PRQL findings. A
fresh `CARGO_TARGET_DIR` rebuilt the CLI from the worktree and returned the
expected empty finding set. For current-source CLI comparisons after tests,
use an isolated target directory or `CARGO_INCREMENTAL=0`, then confirm the
runnable binary timestamp changed before trusting its output.

**2026-07-14 M12 extension:** `cargo clippy --all-targets` left the same trap
after `src/built_in_rules/helpers.rs` changed (search:
`safety_rationale_words`). The focused test binary accepted `same-thread
access`, but `cargo run --verbose` printed `Fresh gruff-rs` and launched an
older debug binary, so a manual matrix reproduced the pre-change
classifications. Repeating the exact scan with a fresh `CARGO_TARGET_DIR`
accepted both hyphenated rationales and rejected the circular one. Treat a CLI
proof after Clippy like a proof after tests or packaging: isolate its target or
force a distinct non-incremental fingerprint, and verify an actual compile.

**2026-07-14 M16 extension:** Focused and full tests compiled the current rule
catalogue, but the following `cargo run --quiet -- list-rules` still exposed
the retired relationship target `sensitive-data.api-key` instead of the live
`src/rules/idiom_security_size_test_definitions.rs` target (search:
`sensitive-data.api-key-pattern`). The normal binary predated both changed
sources, and the debug binary's dependency file still named only
the package-verification copy's 0.4.0 sources as inputs. `CARGO_INCREMENTAL=0 cargo
build` printed `Compiling gruff-rs`, advanced the executable timestamp, exposed
the canonical target, and the complete 85-rule detail scan reported zero
dangling links. A post-test CLI proof must therefore check both the marker and
the executable freshness; a successful test harness alone does not refresh the
normal command.

**2026-10-03 extension:** goat-flow 1.17.0 reordered the gruff playbook's
Availability Check (`.goat-flow/skill-docs/playbooks/gruff-code-quality.md`,
search: `"target/release/$target"`) so the release binary is tried
before `bin/gruff-rs`. In this checkout the release binary was built the
evening before the HEAD commit, so an agent following the playbook verbatim
would have proved fixes against stale code. The preflight row for the wrapper
kept passing because `bin/$target` was still in the list, only no longer first.
`.goat-flow/config.yaml` now pins `hooks.gruff-code-quality.binaries.rs` to
`bin/gruff-rs`, which the playbook treats as project authority and the hook
honours, and `scripts/preflight-checks.sh` (search: `rs: bin/gruff-rs`) asserts
the pin. The hook itself never searched `target/`, and its goat-flow 1.19.0 Node
form still does not: after the `GRUFF_RS_BIN` override and the configured pin it
searches only `vendor/bin`, `node_modules/.bin`, `bin`, `.venv/bin`, `~/.local/bin`
and `PATH` (`.goat-flow/hooks/gruff/analyzer.mjs`, search: `export function discoverAnalyzer`).

**2026-11-22 extension:** The PR 7 before/after benchmark shared a Cargo
target directory across two checkouts. After building the PR head, the next
worktree build returned success and the binary hash still matched the head
receipt. `scripts/test-performance.sh` (search: `PERF_BUILD_TARGET`) now uses
an explicit per-checkout benchmark target for both building and execution.
When comparing revisions, check each receipt against its build artifact.

**2026-12-25 extension:** A publish dry run the evening before had left the
packaged 0.8.0 build in `target/debug`. `scripts/preflight-checks.sh` then ran its
rule-list, smoke and self-scan checks (search: `dogfood_scan`) on that copy, so new
code in `src/` was judged by old code. Only `focused_github_metadata_scan` has its
own fingerprint. Touching one file below `target/package/gruff-rs-0.8.0/src/` made
the next `cargo build` compile the worktree again. After packaging, trust the gate
only once Cargo has compiled.

## Footgun: Cargo Install Will Not Adopt An Unmanaged Existing Binary

**Status:** active | **Created:** 2026-07-13 | **Evidence:** OBSERVED

`cargo install <crate> --version <exact> --locked` can fail with `binary already
exists in destination` when the destination already contains the right binary
but Cargo's install metadata does not own it. This occurs after a release
artifact or package manager placed the executable in the same install root; an
exact `--version` does not make Cargo adopt or overwrite that file.

The M03 validator installer reproduced this with `action-validator 0.9.0`.
`scripts/dependency-install.sh` (search: `install_action_validator`) now checks
the executable at the requested install-root destination first: it reuses an
exact reported version and requests a forced Cargo replacement only when an
existing destination is wrong. Keep that check destination-aware so `--root`
does not accidentally accept a matching binary found elsewhere on `PATH`.

## Footgun: A Workflow Command Can Appear In Several Jobs

**Status:** active | **Created:** 2026-12-20 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** In negative release tests, select the job by name before replacing a command.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Use the helper in `tests/release_workflow.rs` (search: `fn replace_job_yaml_text`) for job-specific edits.
Reserve whole-workflow replacements for text that is unique across the document.

In `.github/workflows/release.yml`, both `source_verify` and `publish_crate` run `cargo package --locked`.
When the YAML migration changed the order of serialized job names, the first match moved to `publish_crate`.
The test `release_workflow_rejects_omitted_candidate_gates` then left the source check intact and the validator correctly accepted it.

## Footgun: Release Pin Tests Scan Shell Source As Commands

**Status:** active | **Created:** 2026-07-15 | **Evidence:** OBSERVED

`tests/release_security_contract.rs` (search: `fn logical_shell_commands`) treats
every non-empty, non-comment line in a reviewed shell script as command text;
it does not mask quoted labels or strings before
`validate_direct_cargo_installs` searches for the literal lowercase prefix
`cargo install `. During M17, the documentation checker label
`'cargo install version'` in `scripts/preflight-checks.sh` (search:
`Cargo install example version`) was therefore reported as an unpinned install
even though it was only user-facing diagnostic text.

Before adding command examples or diagnostics to a release script, run
`cargo test --test release_security_contract -- --nocapture`. Any line that
contains the lowercase executable prefix must be a real or synthetic install
command with both `--version` and `--locked`; non-command labels should use
plain descriptive prose that cannot masquerade as an executable command.

## Footgun: Release Archive Shape Is A Cross-File Contract

**Status:** active | **Created:** 2026-07-13 | **Evidence:** OBSERVED

`.github/workflows/release.yml` (search: `Stage archive and build identity`)
invokes the production `stage-archive` contract. `scripts/release-contract.sh`
(search: `validate_archive_member_names`) requires one top-level directory
containing the binary plus README, two licenses, and CHANGELOG.
`scripts/action-install.sh` (search: `validate_release_member_list`) duplicates
that exact member set so a release archive cannot smuggle extra files into the
action install path.

M04's first production-path harness encoded the named members correctly but
asserted the wrong total: it counted six files instead of the actual five files
plus one directory. The valid fixture then failed as incomplete. The installer
now proves exactness through named presence flags plus duplicate/unexpected
rejection instead of maintaining a second numeric total. Whenever the release
workflow changes archive contents, update the named installer contract and its
valid/unexpected-member fixtures together. Never loosen the installer to accept
arbitrary extra members just to make a publisher change pass.

## Footgun: Perf Harness Empty Patch Must Stay Parseable

**Status:** active | **Created:** 2026-06-11 | **Evidence:** OBSERVED

`scripts/test-performance.sh` includes a changed-region scenario named `src.diff-empty` (search:
`add_scenario "src.diff-empty"`). That scenario must write a syntactically valid unified diff to
`SCRATCH_PATCH`; a zero-byte file is not a no-op patch for the CLI. The parser intentionally rejects
non-unified input in `src/changed_region.rs` (search: `is not a parseable unified diff`), so an empty
scratch file makes the perf harness fail before it can print a summary table.

Mitigation: keep `setup_scenario` for `src.diff-empty` writing a minimal context-only unified diff
(search: `@@ -1,1 +1,1 @@`) rather than truncating the patch with `: > "${SCRATCH_PATCH}"`.

## Footgun: publish-crates.sh Accepts --allow-dirty Without Forwarding It To Cargo

**Status:** active | **Created:** 2026-11-25 | **Evidence:** OBSERVED
**Decision changed:** Before committing a release, inspect packaged crate contents with `cargo package --list --locked --allow-dirty` instead of running `scripts/publish-crates.sh --allow-dirty`, and run `publish-crates.sh` only on a clean committed tree.
**Trigger phase:** SCOPE
**Caught at:** VERIFY

**Prevention:** When verifying packaging before a release commit, invoke `cargo package --list --locked --allow-dirty` directly to confirm tracked files and exclude `.goat-flow/` scratch artifacts. Reserve `bash scripts/publish-crates.sh` for the clean post-commit release step documented in `docs/releasing.md` (search: `## Package Review`).

`scripts/publish-crates.sh` (search: `ALLOW_DIRTY=1`) parses `--allow-dirty` to skip its own dirty-worktree guard, but its downstream `cargo package --list --locked` and `cargo publish --dry-run --locked` commands do not pass `--allow-dirty`. Calling `bash scripts/publish-crates.sh --allow-dirty` on an uncommitted working tree therefore passes the shell check and still fails inside Cargo.

## Footgun: toml 1.x `str::parse::<toml::Value>()` Reads One Value, Not A Document

**Status:** active | **Created:** 2026-11-28 | **Evidence:** OBSERVED
**Decision changed:** Parse Cargo manifests and lockfiles with `toml::from_str::<toml::Value>`, and accept a parser-crate upgrade only after scan output compares byte for byte, not after a clean compile.
**Trigger phase:** ACT
**Caught at:** VERIFY

**Prevention:** Keep `src/project/manifest.rs` (search: `fn parse_manifest_value`) and `src/project/lockfile.rs` (search: `fn parse_lockfile_value`) on `toml::from_str`. After bumping `toml`, `syn`, `regex`, `ignore` or another crate that reads source or project files, compare JSON output for the fixtures and several real Rust repositories against the previous binary and require it to be identical.

Moving `toml` from 0.8 to 1.2 compiled without errors, but `str::parse::<toml::Value>()` now parses a single bare TOML value. Every `Cargo.toml` and `Cargo.lock` then failed to parse, so each scan emitted fatal `manifest-parse-error` and `lockfile-parse-error` diagnostics and exited `2`. The PostToolUse quality hook surfaced it as "Invalid Cargo.toml" against this repository's valid manifest. Restoring only the two `str::parse` calls in a scratch copy fails 258 of 544 tests, so the suite also guards it once it runs.

## Footgun: The Declared MSRV Is Not Built Anywhere

**Status:** active | **Created:** 2026-11-28 | **Evidence:** OBSERVED
**Decision changed:** Before trusting or changing `rust-version`, build the crate with that exact toolchain; a green CI run on the pinned toolchain says nothing about the minimum.
**Trigger phase:** VERIFY

**Prevention:** The CI `msrv` job (`.github/workflows/ci.yml`, search: `Read the declared minimum Rust version`) builds with whatever `Cargo.toml` (search: `rust-version`) declares; preflight does not, so run `cargo +<rust-version> check --locked` locally after changing a `const` rule table or a dependency. Keep the README's two `Rust 1.90+` lines in step with `rust-version`.

Until that job existed, CI (`.github/workflows/ci.yml`, search: `CI_RUST_TOOLCHAIN`) and preflight built only the pinned toolchain, so `rust-version` drifted without any check failing. 0.6.0 declared 1.88 and v0.5.0 declared 1.82, yet both fail to compile on 1.88 with `E0080` "reference to mutable memory in `const`" in rule tables such as `src/built_in_rules/test_rules.rs` (search: `const TEST_CHECKS`). Rust 1.89 also fails, and 1.90 is the first release that builds the crate and passes its suite (measured 2026-11-28), so `rust-version` is now 1.90.
