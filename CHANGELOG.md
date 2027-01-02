# Changelog

## Unreleased

### Changed

- **BREAKING:** `test-quality.discarded-check` now warns by default about standalone `matches!` calls whose results a test discards.
  A gate that fails on warnings can now fail after upgrading. To opt out, set `rules.test-quality.discarded-check.enabled` to `false`.
- Checking an edited file in a large Rust project is faster because Gruff skips parsing unrelated modules when it can. Full scans also spend less time matching rules and writing JSON reports.

## v0.9.0 - 2026-12-30

### Added

- `test-quality.discarded-check` flags a standalone `matches!` call in a test, because its result cannot fail the test. It is off by default. Turn it on with `rules.test-quality.discarded-check.enabled: true`.

### Changed

- **BREAKING: Rust baselines now use `gruff.baseline.v4`.** In v3, fixing a warning on a variable could bring back a reviewed function with the same name, or move its review to another function. A review of a method in one trait could also hide a new warning on the same method name in another. Version 0.9.0 still reads v3 but never replaces the file, even with `--force`, and shows a finding again if its v3 review may no longer match. In seven projects, 1,165 of 26,072 reviews came back. [Save the new file separately](UPGRADING.md#upgrade-a-rust-v3-baseline).
- `analyse --generate-baseline` exits `2` if a narrower scan would drop reviews it did not check. Repeat the original scan, or pass `--force` to drop them.
- `--generate-baseline` without a path now writes `gruff-baseline.json` at the project root. To save in the current directory, type `--generate-baseline gruff-baseline.json`.
- Saving a baseline exits `0` when it accepts every finding. Only findings it cannot save, such as secrets, can fail the run.
- `summary` accepts `--baseline PATH` and `--no-baseline`.
- `init` writes a smaller config that inherits rule defaults on upgrade. `init --force` keeps local ignores and overrides that differ from current defaults, and lists each setting it removes.
- Text reports show scan status and reviewed counts, with security findings first. Some documentation rules show at most ten examples each. Use `analyse --format json` for the complete list.
- `hook --diff -` reports whole-file findings, such as `size.file-length`, for files the patch adds, renames or copies, so `--fail-on` can stop on them. They stay hidden for files it only edits.
- Documentation rules also check the methods a trait declares, and name them like `Store::get`. This can add many findings, so update your baseline if you use one.
- `docs.missing-return-doc` gives more specific advice, such as to say what has finished when a call returns `Ok(())`. The advice from `docs.missing-param-doc` and `docs.missing-public-doc` is more specific too.
- `docs.commented-out-code` reports each unbroken block of disabled code once, not once per line. It also reports disabled calls and macros, such as `// dbg!(&value);`, and skips comments that introduce example code, such as `// This expands to:`.
- `concurrency.blocking-call-in-async` also reports calls through an import, such as `fs::read(...)` after `use std::fs;`, and more blocking calls, such as `std::fs::remove_file` and `TcpStream::connect`.
- `concurrency.lock-across-await` skips locks taken with `.lock().await`, `.read().await` or `.write().await`, because async locks are made to be held across an await.
- `dependency.duplicate-locked-version` skips a duplicated package that only other duplicated packages depend on, such as the `windows-*` crates below `windows-targets`.
- `complexity.cognitive` counts a run of the same operator, such as `a && b && c`, once, so fewer functions report.
- `sensitive-data.private-key` also reports password-protected and OpenPGP private keys.

### Fixed

- An extremely long expression, such as 100,000 nested `match` or `if` expressions, no longer crashes the scan. More than 10,000 operators in one expression give a `parse-error` and exit `2`, as deeply nested brackets do.
- Scans no longer hang or run out of memory when a config file, `Cargo.toml`, `Cargo.lock`, `.gitignore`, `.ignore` or default baseline is a pipe or a link to a device. They treat it as missing, and `init --force` and `--generate-baseline` do not overwrite it.
- The error for another Gruff tool's baseline now names that tool, whichever format the file uses. It suggests a separate filename instead of a migration that could not work.
- The error from `--diff staged` now names files with merge conflicts. It used to mention only unstaged edits.
- `hook --report-size-crossings` no longer mistakes adding or removing a function for growth in another with the same name. It compares them in order, and only if both versions have the same number.
- Rules that skip test code now skip any file loaded only by `#[cfg(test)]` modules, not just `tests.rs`, and any file that opens with `#![cfg(test)]`. This includes hooks and single-file scans. The waste and error-handling rules also skip `benches/`.
- `waste.unwrap-expect` skips calls that hide no recoverable error: poisoned locks, thread joins, `write!` into a `String`, conversions of literals and fixed-length slices, values that an enclosing condition already checked, and calls with a written reason in the `expect` message or a comment.
- `waste.unwrap-expect` and `waste.unnecessary-clone-candidate` skip code in `#[cfg(test)]` macros and in macros inside a test module.
- Dead-code rules skip names that start with `_` and files that a compile-test harness feeds to the compiler, such as `tests/ui/lint.rs`.
- `error-handling.production-panic` skips a `panic!` that is named in a comment, quoted for generated code or described in the function's rustdoc.
- `concurrency.blocking-call-in-async` skips `async_std::fs::read`, calls inside `spawn_blocking`, paths in comments, and a `Command` unless the function waits for it, as with `.output()` or `.status()`. It also skips closures and nested functions unless a method such as `map` calls them on the spot, and names `std::fs::read_dir` correctly.
- `security.unsafe-block` accepts a `SAFETY:` comment above the statement that contains the unsafe block, and one comment above neighbouring one-line `unsafe impl` items.
- `security.tls-verification-disabled` also reports `danger_accept_invalid_hostnames(true)` and the matching calls of lettre, ureq and openssl.
- `security.github-actions-unpinned-action` skips actions from the project's own GitHub owner, read from `repository` in `Cargo.toml`.
- `sensitive-data.private-key` skips a block that is empty or holds only a mask, such as `...` or `****`, or a placeholder such as `<your key here>`.
- `dependency.missing-package-metadata` accepts `license-file` and values inherited from the workspace, and skips manifests without a package and packages with `publish = false`.
- `performance.regex-in-loop` skips a pattern held in a variable.
- Documentation rules skip functions whose rustdoc comes from `#[doc = include_str!(...)]`, and recognise a parameter such as `r#type` when its docs call it `type`.
- `docs.missing-return-doc` accepts summaries such as `Gets the length`, `Creates a queue` and `Checks if the queue is empty`.
- `docs.missing-errors-section` accepts named errors such as ``returns a [`SendError`]`` and leaves functions without rustdoc to `docs.missing-public-doc`.
- `docs.missing-panics-section` accepts the heading `# Panic` and sentences such as `This will panic otherwise.`
- `docs.missing-safety-section` skips a safe function that declares an `unsafe fn` inside its body, and also checks `unsafe extern "C" fn`.
- `test-quality.ignored-without-reason` accepts a comment beside `#[ignore]`, and `test-quality.trivial-assertion` ignores `assert!(false)` after an expected panic.

## v0.8.0 - 2026-12-24

### Added

- `hook --report-size-crossings` reports oversized functions that reach the upper size band. If the hook cannot measure prior function sizes, it exits with code `2`.
- `analyse` and `report` accept `--profile security` to run and score only security and sensitive-data rules. `--profile default` preserves the configured selection.
- `gruff-rs list` prints the command table.
- JSON analysis reports list the files counted in `paths.analysedFiles` under `paths.extensions.rs.paths.scanned`.
- `hook --diff -` and `analyse --diff -` accept unified patches on standard input without running Git. `analyse --diff-patch -` still works.
- `analyse --diff-base REF` selects a Git base with or without a bare `--diff`. Like `--since` and Git-backed `--diff` modes, it requires `--diff-git-unsafe`.

### Changed

- **BREAKING:** `hook --diff` with a ref, `staged` or `unstaged` no longer checks untracked files, so a hook that failed on a new untracked file can now pass. Use `--diff working-tree` to include them.
- **BREAKING:** A scan now exits with code `2` if the path of a file it would check starts with a drive prefix such as `C:`, contains a literal backslash on POSIX, or is not valid UTF-8. Rename the file or exclude it with `paths.ignore`, because reports cannot identify it reliably. Diff scans check only the changed files.
- **BREAKING:** `analyse` and `hook` now exit with code `2` for a directory link to source files outside the project, which they used to skip. With `--diff`, the same applies to a linked file. Pass the real path instead. Links that hold only ignored or unsupported files still pass.
- **BREAKING:** `analyse --diff` and `analyse --since` now report every finding in a file that you move or rename without editing, as `hook --diff` already did. A gate that used to pass can now fail. If you use a baseline, regenerate it after the move to accept the old findings.
- **BREAKING:** `analyse --generate-baseline` now exits with code `2` with `--diff`, `--diff-base`, `--diff-patch`, `--since` or `--changed-ranges` and leaves the file unchanged. It used to replace the whole baseline with only the findings in the changed code. Save from a run without those options.
- `gruff-rs init` now seeds `.antigravitycli/**` into `paths.ignore` and no longer seeds `.github/**`, so GitHub Actions workflow security rules run on newly initialized projects.
- Valid empty stdin patches now exit `0` with `analysedFiles: 0` and zero diagnostics, and valid quiet or zero-match diff runs no longer emit unconditional `patch-filter` or `partial-context-rule-suppressed` diagnostics under `--fail-on-diagnostics`.
- YAML parsing limits alias expansion and omits source excerpts from errors. Scans still use the last value of a repeated config key. Remove duplicate keys before running `migrate-config`, which rejects ambiguous settings.

### Fixed

- The `# Panics` check follows calls through macro wrappers and ignores unused local functions and closures.
- `hook --diff working-tree` now includes untracked files with non-ASCII names.
- `analyse --diff` now checks changed files that you name through a symlink, including with `--diff -`. `hook --diff` no longer reports their existing findings as new.
- `analyse --format json` no longer crashes when you name a directory link to a folder outside the project.
- Stdin patches in nested crates now resolve both `--relative` and `--no-relative` paths (ties resolve to repo root) by comparing every file the patch names, including files that Gruff does not scan. They also analyse pure rename-only destinations whole-file, validate base85 row lengths, octal modes, binary blocks, and lone new-file headers, and skip unrelated broken or non-portable files on zero-match `hook <dir> --diff -` runs.
- `hook --diff` no longer reports old findings in a folder such as `build/` as new when the project's `.gitignore` allows that folder.
- Git diff scans check files with unresolved merge conflicts in full. `hook --diff unstaged` used to miss their findings.
- `analyse --diff` no longer fails when a changed file excluded by `paths.ignore` has a name such as `a:b.rs`.
- `analyse --diff -` and `hook --diff -` now exit with code `2` for a reversed Git patch (`git diff -R`). Its line numbers may not match your files. Pipe the patch without `-R`, or swap the two revisions.
- `analyse --diff-patch`, `analyse --diff -` and `hook --diff -` exit with code `2` if the patch names an added or deleted file without its content, as `git diff -D` does for deletions. Pipe the patch without `-D`. Empty files still pass.
- `analyse --diff-patch`, `analyse --diff -` and `hook --diff -` exit with code `2` for a patch made with Git's `diff.mnemonicPrefix` setting. `--diff-patch` used to pass without reporting anything. Pipe `git diff --src-prefix=a/ --dst-prefix=b/` instead.
- `analyse --diff` and `analyse --since` now check source files that Git marks as binary. If a file contains a NUL byte, they exit with code `2`.
- `analyse --generate-baseline` no longer writes a baseline when the scan fails, for example on a file that does not parse. Your existing baseline stays unchanged. It used to lose the reviews for the file that failed.
- `analyse --generate-baseline` no longer replaces a `gruff-baseline.json` written by another Gruff tool, such as gruff-ts. Choose another file name, or pass `--force` to replace it.
- `hook --report-size-crossings` now emits JSON `usage-error` for `--diff` with `--baseline` or `^!`/`^@`/`^-` ranges, clears findings on fatal current diagnostics, and rejects ambiguous refs.

## v0.7.0 - 2026-12-12

### Added

- **Three security rules, on by default:** `security.timing-safe-comparison` (a MAC or secret hash compared with `==` or `!=`), `security.jwt-verify-bypass` (JWT verification off, or claims read before it) and `security.plaintext-transport-literal` (a remote `http://` request sent with `reqwest`, `ureq`, `isahc`, `attohttpc` or `minreq`). Disable one with `rules.<id>.enabled: false`.
- Rust suppression comments naming an unknown or retired rule ID warn with `suppression-unknown-rule`. The run still passes, but `hook --fail-on-diagnostics` exits `1`.

### Changed

- **Now on by default:** `security.github-actions-broad-permissions`, `security.hardcoded-bind-all-interfaces`, `security.process-command`, `security.ssrf-candidate` and `security.unsafe-deserialization`. Baselines made while they were off don't cover their findings.
- `security.process-command` reports shells and caller-chosen programs or arguments, not fixed programs with literal, derived, validated or numeric arguments.
- `security.ssrf-candidate` skips URLs passed to a `validate*` call that fails with `?`, and unsent requests built for an in-process router.
- `security.github-actions-broad-permissions` allows a workflow-level `contents: write` that every job inherits and uses through `secrets.GITHUB_TOKEN` or `github.token`.
- `hook` marks `partial-context-rule-suppressed` and `patch-filter` as `info`; `--fail-on-diagnostics` still counts them.
- `docs.missing-return-doc` also checks unit, diverging and `Result<()>` returns. `rules.docs.missing-return-doc.options.everyCallable: false` restores the narrower check.
- `docs.weak-safety-rationale` also checks SAFETY comments on `unsafe impl` blocks.
- Every visible option has `--help` text, and multi-file scans use up to eight threads without changing reports.

### Removed

- **BREAKING: `ci.github-event-shell-interpolation` and `security.sql-dynamic-query` are removed**, because none of their reviewed findings held up. Naming one in config, `--include-rule` or `--exclude-rule` exits `2`; `gruff-rs migrate-config --config <old> --output <new>` removes them.

### Fixed

- `docs.missing-public-doc` accepts `#[doc = "..."]`, and `docs.missing-errors-section` accepts `Infallible` and `!` errors.
- `docs.missing-panics-section` and `waste.unwrap-expect` skip `const` and `static` initializers, and `size.parameter-count` reports a long trait method once.
- A Rust file containing a NUL byte exits `2` with a `parse-error`.
- A root scan that skips an invalid UTF-8 file keeps its reviewed baseline entries.
- Config errors show a runnable migration example.
- Directory scans name binary certificate and key files and carry on, and a linked directory reports the real project's paths.
- Ignored tests accept a reason in a line comment above the attribute, and `security.unsafe-block` checks unsafe trait implementations for a SAFETY comment.
- **Scans limited to some files or folders, and diff or patch scans that leave out a Rust file, no longer report unscanned baseline entries as resolved**, so pruning keeps reviews that still apply.
- **Staged scans refuse a file with unstaged edits.** `analyse --diff staged --diff-git-unsafe` exits `2` with a `changed-region` diagnostic instead of a false clean result. Stage or stash the edits, or use `--diff working-tree`.
- **Deeply nested brackets no longer crash scans.** Brackets nested past 256 levels give a `parse-error` and exit `2`, and text rules still run. Nesting without brackets, such as a 5,000-term `+` chain, analyses.

## v0.6.0 - 2026-11-29

0.6.0 adopts the contracts all five gruff ports share. `UPGRADING.md` lists every migration command, removed or off-by-default rule and renamed JSON field, and the way back to 0.5.

### Breaking Changes

- **BREAKING: JSON is `gruff.analysis.v3` and `gruff.summary.v3`.** `summary --format json` drops `findings`, `filePath` becomes `file`, and Rust-only data moves to `extensions.rs`.
- **BREAKING: Hooks emit `gruff.hook.v2`.** Exit `0` is below the gate, `1` means `--fail-on`, `--fail-on-new` or `--fail-on-diagnostics` tripped, and `2` means the run couldn't happen.
- **BREAKING: `list-rules --format json` returns `{"rules": [...]}`** with named `thresholds` maps.
- **BREAKING: Baselines are `gruff.baseline.v3` with line-free identities**, so edits above a finding keep its review. Migrate a 0.5 file with `gruff-rs analyse --migrate-baseline <old> --generate-baseline <new>`. Sensitive-data findings can't be baselined; use `sensitiveExclusions`.
- **BREAKING: SARIF `partialFingerprints.gruffFingerprint` uses the baseline identity**, so existing alerts close and reopen once.
- **BREAKING: Every score changes.** Grades no longer scale with project size, errors weigh more and advisories less, and a run that evaluates nothing scores `null`.
- **BREAKING: `failOn:` replaces the per-command `minimumSeverity:` map**, which now exits `2`; `migrate-config` renames it.
- **BREAKING: Default scans use the shared fallback ignores.** Files named on the command line bypass Git and fallback ignores, and `target` and VCS internals stay excluded even with `--include-ignored`.
- **BREAKING: Fifteen rules are removed and eight are off by default.** Naming a removed rule in config, `--include-rule` or `--exclude-rule` exits `2`, `migrate-config` strips it, and its baseline rows report as resolved. Enable an off-by-default rule with `rules.<id>.enabled: true` or `--include-rule <id>`; a `severity:` override alone doesn't.
- **BREAKING: `sensitive-data.*` rules default to `warning`**, so `--fail-on error` no longer fails on a secret unless you set `rules.<id>.severity: error`.
- **BREAKING: Twelve rules change confidence**, and with it their score weight; `list-rules <rule_id>` shows each rule's confidence.
- **BREAKING: `docs.missing-public-doc`, `docs.missing-param-doc` and `docs.missing-return-doc` check every function by default.** `rules.<id>.options.everyCallable: false` limits them to public functions.
- **BREAKING: Building from source requires Rust 1.90.**

### Added

- **`gruff-rs migrate-config --config <old> --output <new>`** upgrades a 0.5 config, renaming `minimumSeverity:` maps to `failOn:` and removing retired keys and rule IDs.
- **`analyse --migrate-baseline <old> --generate-baseline <new>`** copies 0.5 reviews into a new v3 file; overwriting a non-v3 `gruff-baseline.json` needs `--force`.
- **`sensitiveExclusions`** hides one reviewed sensitive-data finding by rule ID, path, optional `symbol` and required `reason`, and lists it in `suppressions[]`. Invalid entries exit `2`.
- **Inline suppressions:** matching Clippy and rustc `allow` or `expect` attributes, and `zizmor: ignore[...]` workflow comments.
- **`test-quality.duplicate-test-body`**, on by default, flags three or more near-identical tests in one module.
- **`deepScanBudget` and `--deep-scan-budget LINES:BYTES|off`** skip syntax-tree analysis for Rust files over 20,000 lines or 2,000,000 bytes, with a `bounded-deep-scan` diagnostic.
- `rules.sensitive-data.high-entropy-string.thresholds` accepts `minLength` and `entropy`.

### Changed

- **Security rules, including security-pillar `dependency.*` and `ci.*`, and sensitive-data rules except `sensitive-data.pii-test-fixture` skip test, fixture and example files**, logging each skip. **A real vulnerability or credential there is no longer reported.**
- **Vendored, built and minified files are skipped**, even under a `.gitignore`. Use `--include-ignored` or name the file to scan it.
- `sensitive-data.high-entropy-string` skips lockfiles, UUIDs and commit references, vendor sample secrets no longer report, and `sensitive-data.aws-access-key` adds temporary `ASIA` keys.
- `size.function-length`, `size.file-length` and `test-quality.long-test` count code lines only, and `size.*` and `complexity.*` findings under 1.5x the limit are advisory.
- Function findings point at the `fn` line, which moves line-sensitive `fingerprint` values but not baselines.
- `security.github-actions-unpinned-action` exempts `actions/*` and `github/*`, and `security.github-actions-secrets-in-pr` reports only `pull_request_target`.

### Fixed

- `--config`, `--baseline` and `--generate-baseline` resolve from the launch directory, and a broken `--config` with an out-of-root target exits `2` instead of panicking with exit `101`.
- Project-root discovery stops at `.git`, so a nested repository doesn't inherit an ancestor's config.
- An unreadable scope or empty `--changed-ranges` exits `2` with a `changed-region` diagnostic.
- Raw identifiers such as `r#match` no longer break baseline identities; regenerate affected baselines once.
- `--include-rule` and `--include-pillar` override `rules.ignore`, and `--show-*` and `--hide-*` reject unknown names with exit `2`.
- Many Rust, documentation and GitHub Actions rules report fewer false positives.

### Known Limitations

- **Migrated baselines drop a review when the finding's message changed**, so those findings return as new.

## v0.5.0 - 2026-08-16

- **GitHub Action:** takes newline-delimited `argv`, rejects `args`, and installs an exact `X.Y.Z` version verified by SHA-256.
- Sensitive findings show markers instead of secret or PHI previews, and Markdown reports escape finding fields.
- `test-quality.unwrap-in-test` is off by default, and `size.file-length` allows 1000 code lines at error, replacing the 600-line warning.
- `security.process-command` needs `std` provenance, and GitHub Actions checks read workflow structure.
- Remote-shell, lock-across-await, SQL, naming, unsafe-block and doc rules report fewer false positives.

## v0.4.0 - 2026-06-14

The report schema is unchanged.

- Dead-code findings wait for a scan of the whole Rust tree, and broad scans skip non-UTF-8 text with a diagnostic instead of failing.
- Dead-code, path-traversal, lock-across-await, dynamic SQL and high-entropy checks report fewer false positives.
- **Removed `modernisation.public-field` and `test-quality.no-assertions`.**

## v0.3.0 - 2026-06-09

- **New `hook` command** emits `gruff.hook.v1` for changed regions, or only new findings with `--baseline` or `--diff <ref>`.
- `analyse` limits findings to changed lines with `--diff-patch`, `--changed-ranges`, `--since` or `--diff`. `--since` and `--diff` need `--diff-git-unsafe`.
- **New `check-ignore` command** explains why gruff ignores a path.
- Baselines label findings `new`, `unchanged` or `resolved`, a `gate:` block caps counts, and `--fail-on-new` gates on new findings only.
- Adds nine security rules and two secret checks, and removes `complexity.npath`, `metrics.halstead-volume`, `metrics.maintainability-pressure` and `design.god-function`.
- JSON adds `file` beside the deprecated `filePath`.

## v0.2.0 - 2026-05-28

See `UPGRADING.md` to migrate from 0.1.x.

- **Breaking: `analyse --fail-on` defaults to `advisory`** (was `error`). Restore it with `--fail-on error` or `minimumSeverity.analyse: error`.
- **Breaking: `.gruff-rs.yaml` requires `schemaVersion: gruff-rs.config.v1`**, which `init --force` adds.
- **Breaking: JSON is `gruff.analysis.v2` and `gruff.summary.v2`.**
- `excludeFromScore: true` removes a rule's score penalty, `list-rules <rule_id>` shows a detail card, and findings get a line-insensitive `stableIdentity`.
- Baseline and diff scans add `perRuleDeltas[]`, and `minimumSeverity:` sets per-subcommand `--fail-on` defaults.
- A config's `accepted_abbreviations` replaces the larger default list; run `init --force` to pick it up.

## v0.1.1 - 2026-05-24

- Ten new default-on rules: four `modernisation.*` lints, four `docs.missing-*` rules, `security.path-traversal-candidate` and `test-quality.should-panic-without-expected`.
- `gruff-rs init` writes a default `.gruff-rs.yaml`, keeping custom `paths.ignore`.
- Default `paths.ignore` skips agent directories and lockfiles, and `--baseline` takes a path.

## v0.1.0 - 2026-05-23

First public release, shipped as one binary.

- Commands: `analyse`, `report`, `summary`, `list-rules`, `dashboard`, `completion`.
- Formats: text, JSON (`gruff.analysis.v1`), SARIF 2.1.0, HTML, Markdown, GitHub annotations, hotspot.
- Rules across eleven pillars, `.gruff-rs.yaml` config, baselines and patch-diff filtering.
