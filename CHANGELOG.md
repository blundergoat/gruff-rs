# Changelog

## v0.7.0 - 2026-12-12

### Added

- **Three new security rules, on by default** - `security.timing-safe-comparison` reports a computed MAC, or a hash beside a secret-looking name such as `signature` or `password`, compared with `==` or `!=` instead of `ring::hmac::verify`, the `hmac` crate's `verify_slice` or `subtle::ConstantTimeEq`. `security.jwt-verify-bypass` reports JWT signature validation turned off or claims used beyond logging before the same token is verified. `security.plaintext-transport-literal` reports an `http://` URL naming a remote host in a request the same function sends with `reqwest`, `ureq`, `isahc`, `attohttpc` or `minreq`. Set `rules.<id>.enabled: false` to turn one off.
- Gruff suppression comments in Rust files that name an unknown or retired rule ID now give a `suppression-unknown-rule` warning. The run still passes; `hook --fail-on-diagnostics` exits `1` on it.

### Changed

- **`security.github-actions-broad-permissions` and `security.hardcoded-bind-all-interfaces` are on by default** - They report without a config change, and a baseline generated while they were off does not cover their findings. On ripgrep, tokio and rust-clippy they add 2 findings: 1 broad-permissions finding in ripgrep and 1 all-interfaces finding in tokio. Set `rules.<id>.enabled: false` to turn one off.
- **`security.process-command`, `security.ssrf-candidate` and `security.unsafe-deserialization` are on by default** - They report without a config change, and a baseline generated while they were off does not cover their findings. On ripgrep, tokio and rust-clippy they add 10 findings, all `security.process-command`: 3 in ripgrep and 7 in rust-clippy. Set `rules.<id>.enabled: false` to turn one off.
- **`security.process-command` reports shells and programs or arguments a caller chose** - A fixed program given literal, derived or validated arguments, or a numeric parameter, no longer reports; `cmd.exe`, `/bin/sh` and a program passed by reference now do. On 17 Rust repositories it kept all 18 findings reviewers judged right and dropped 18 of the 20 judged wrong.
- `security.ssrf-candidate` skips a URL passed directly to a `validate*` call whose failure propagates with `?`, and a request the function builds for an in-process router or extractor and never sends. On 17 Rust repositories it kept both findings judged right and dropped all 4 judged wrong.
- `security.github-actions-broad-permissions` skips a workflow-level `contents: write` when every job inherits the grant and references `secrets.GITHUB_TOKEN` or `github.token` in an expression. Additional write scopes keep the warning.
- `hook` marks `partial-context-rule-suppressed` and `patch-filter` as `info`. Both still count toward `--fail-on-diagnostics`.
- Every visible command-line option now has a description in `--help`.
- `docs.missing-return-doc` checks unit and diverging returns and unit success values in `Result`; prose such as "Returns `Ok(())` once saved" documents a unit success value. The ripgrep scan went from 384 to 498 findings for this rule, an increase of 114. Set `rules.docs.missing-return-doc.options.everyCallable: false` to skip these checks and keep the narrower public value-return check.
  - Its messages name the kind of return left undocumented, and a `->` in a function body, such as a nested function's, no longer makes a unit function count as returning a value.
- `docs.weak-safety-rationale` also reports short or vague SAFETY comments on `unsafe impl` blocks.
- A scan of more than one file reads, parses and checks its files on up to eight threads, one for each available CPU core. Reports are unchanged. On a 24-core Linux machine, the median of five scans fell from 6.20 s to 1.81 s for rust-clippy (2,651 files) and from 2.36 s to 0.57 s for tokio (852 files), and rust-clippy's peak memory fell from 868 MiB to 703 MiB. A scan of one file still runs on a single thread.

### Removed

- **BREAKING: `ci.github-event-shell-interpolation` and `security.sql-dynamic-query` are removed** - No judged finding of either was right. A config that names one exits `2` and says the rule was retired in 0.7.0; `gruff-rs migrate-config --config <old> --output <new>` drops the entries. `--include-rule` and `--exclude-rule` reject them with exit `2`.

### Fixed

- `docs.missing-public-doc` accepts outer `#[doc = "..."]` attributes and suggests converting a plain comment directly above a public item into rustdoc. `docs.missing-errors-section` accepts `Result` with an `Infallible` or `!` error type.
- `docs.missing-panics-section` names the operation that can panic, including `unwrap_err`, `expect_err`, `assert!`, `assert_eq!` and `assert_ne!`. This rule and `waste.unwrap-expect` skip compile-time initializers in `const` and `static` items. `size.parameter-count` reports a long trait method signature once at its declaration.
- Across 158 ripgrep files, all five counts held steady: 1,409 public-doc findings, 43 errors-section findings, 11 panics-section findings, 112 unwrap-expect findings and zero parameter-count findings. All 11 panic messages now identify the operation.
- Rust source containing a NUL byte exits 2 with a `parse-error` diagnostic naming the file.
- A root scan that skips a supported text file with invalid UTF-8 preserves reviewed baseline entries. The skipped file may still hold a reviewed finding.
- Config errors show a runnable migration example and how to check the migrated YAML file.
- Directory scans name binary certificate and key files and continue. A linked directory gives the same report paths as the real project. Ignored tests accept a reason in line comments above their attributes, and `security.unsafe-block` now checks unsafe trait implementations for a nearby SAFETY comment.
- **A partial scan no longer reports unscanned baseline entries as resolved.** A scan of one file or folder used to count every reviewed finding in the files it did not read as resolved, so pruning the baseline after that scan dropped reviews that still applied. Only a whole-project scan, with no path or a path that resolves to the project root, now counts resolved findings; a scan such as `analyse src`, or a diff or patch scan that leaves out any Rust file, reports 0 resolved.
- **A staged scan refuses a file that also has unstaged edits.** `analyse --diff staged --diff-git-unsafe` matched the staged line numbers against the file on disk, so after you edited other lines of a staged file without staging them, a finding on the staged lines could move out of range and the check came back clean. It now exits `2` with one `changed-region` diagnostic naming the file, as gruff-go does; stage or stash the other edits, or use `--diff working-tree`. An unstaged edit in a file you did not stage still blocks nothing.
- **Deeply nested Rust files no longer abort the scan.** A Rust file nested a few thousand levels deep (fewer on Windows) used to crash gruff-rs with no report. Brackets nested more than 256 levels deep now give a `parse-error` diagnostic instead of a parse, so the run exits `2` and text rules still check that file; nesting without brackets, such as a 5,000-term `+` chain, analyses.

## v0.6.0 - 2026-11-29

All five gruff ports now share one set of JSON (`gruff.analysis.v3`, `gruff.summary.v3`), baseline (`gruff.baseline.v3`), hook (`gruff.hook.v2`), scoring, discovery and config contracts. The catalogue goes from 85 to 71 rules (15 removed, 1 added; 61 on by default, 10 opt-in). `UPGRADING.md` has every migration command and the way back to 0.5.

### Breaking Changes

- **BREAKING: Machine JSON is `gruff.analysis.v3` and `gruff.summary.v3`.** `summary --format json` is the analysis envelope without `findings`. `findings[].filePath`, `score.topOffenders[].filePath` and top-level `suppressedCount` are removed (read `findings[].file`, `score.topOffenders[].file` and `summary.suppressedFindings`); ignored paths move from `paths.ignoredPathDetails` to `paths.details` and Rust-only data to `extensions.rs`. `docs/output-formats.md` lists the rest of the v3 shape.
- **BREAKING: Agent hooks emit `gruff.hook.v2` instead of `gruff.hook.v1`.** The envelope adds required `run` and `suppressions` keys, and exits are `0` (below the gate), `1` (`--fail-on`, `--fail-on-new` or `--fail-on-diagnostics` reached) and `2` (the run could not happen). Consumers that validate the exact key set must update.
- **BREAKING: `list-rules --format json` returns `{"rules": [...]}`.** Each scalar `threshold` becomes a named `thresholds` map such as `{"maxLines": 1000}`.
- **BREAKING: Baselines are `gruff.baseline.v3`, keyed by a line-free identity.** A row hashes tool language, rule ID, path and subject (symbol plus declaration ordinal, or the digit-normalised message), so edits above a finding keep its review and extra occurrences report as new. A 0.5 (`gruff.baseline.v1`) baseline fails closed and names `gruff-rs analyse --migrate-baseline <old> --generate-baseline <new>`. Sensitive-data findings are only counted under `sensitive.counts` and can no longer be baselined; use `sensitiveExclusions`.
- **BREAKING: SARIF `partialFingerprints.gruffFingerprint` uses the baseline identity.** Existing code-scanning alerts close and reopen once (same-named declarations in one file split apart), then survive ordinary edits. Sensitive findings carry no `partialFingerprints`.
- **BREAKING: Every score changes.** Each pillar scores `floor + (100 - floor) / (1 + density / densityScale)`, so a project's grade no longer depends on its size; the error weight rises `8 -> 12`, the advisory weight falls `1.5 -> 1`, and grade boundaries stay `A>=90`, `B>=80`, `C>=70`, `D>=60`. A run that evaluates nothing scores `null` and shows `Composite: n/a (nothing evaluated)`, and `score.pillars[]` lists every rule-backed pillar with `applicable` and `grade`.
- **BREAKING: `failOn:` replaces the per-command `minimumSeverity:` map.** The old map fails with exit `2`; scalar `minimumSeverity:` now only hides findings below one severity. `gruff-rs migrate-config --config <old> --output <new>` renames it.
- **BREAKING: Default scans follow the shared fallback ignore policy.** Fallback ignores defer to `.gitignore` and match at any depth, and files named on the command line bypass Git and fallback ignores. `target` and VCS internals stay excluded, even with `--include-ignored`.
- **BREAKING: Fifteen 0.5 rules are removed (ADR-024).** Config entries, `--include-rule` and `--exclude-rule` that name one exit `2`, and `migrate-config` strips them; old baseline rows for them report as resolved.
  - Below the precision deletion floor: `concurrency.unbounded-channel`, `docs.stale-todo`, `modernisation.manual-is-empty`, `naming.boolean-prefix`, `naming.generic-function`, `performance.clone-in-loop`, `performance.format-in-loop`, `test-quality.conditional-logic`, `test-quality.sleep-in-test`, `waste.unreachable-code`.
  - Right less than half the time: `dependency.path-source` (0/13 actionable), `error-handling.public-unwrap` (14/44), `security.path-traversal-candidate` (1/20), `sensitive-data.database-url-password` (0/25), `sensitive-data.hardcoded-env-value` (0/25).
- **BREAKING: Eight rules are off by default.** Re-enable one with `rules.<id>.enabled: true` or `--include-rule <id>` (which also narrows the run); a `severity:` override alone leaves it off, and an earlier `init` config that lists `enabled: true` keeps it on.
  - `complexity.cyclomatic`: 23/45 actionable at >=1.5x the limit, below the 0.60 floor.
  - `security.process-command`, `security.unsafe-deserialization`: input provenance unresolved.
  - `security.github-actions-broad-permissions`, `security.hardcoded-bind-all-interfaces`: 1 and 9 findings, too few to establish the floor.
  - `ci.github-event-shell-interpolation`, `security.sql-dynamic-query`, `security.ssrf-candidate`: 0/4 judged findings each.
- **BREAKING: All nine `sensitive-data.*` rules default to `warning`.** `--fail-on error` no longer fails on a secret unless you set `rules.<id>.severity: error`.
- **BREAKING: Rule confidence follows measured precision and applies to every built-in finding.** Ten rules change confidence (high at >= 0.85 error-adjusted precision, medium >= 0.70, low below), which changes their score weight.
  - Down: `complexity.cognitive` (high to low); `error-handling.production-panic`, `security.unsafe-block`, `sensitive-data.private-key`, `waste.unwrap-expect` (high to medium).
  - Up to high: `dead-code.unused-private-function` (from low); `docs.missing-public-doc`, `docs.weak-safety-rationale`, `naming.short-variable`, `security.github-actions-unpinned-action` (from medium).
  - Detectors no longer override it, so `modernisation.manual-contains` findings drop to medium and medium `docs.missing-public-doc` and `security.github-actions-remote-shell` findings rise to high.
- **BREAKING: Three documentation rules check every function by default.** With `everyCallable: true`, `docs.missing-public-doc`, `docs.missing-param-doc` and `docs.missing-return-doc` also check private, crate-visible and bridge-macro functions and `const`/`static` closures, require a `Result`'s success value to be described, and require exact parameter names. Set `rules.<id>.options.everyCallable: false` to check public functions only.
- **BREAKING: Building from source requires Rust 1.90.** `cargo install gruff-rs --locked --version 0.6.0` fails on Rust 1.89 and earlier; upgrade the toolchain or use a prebuilt binary.

### Added

- **`gruff-rs migrate-config --config <old> --output <new>`.** Writes an upgraded copy of a 0.5 config: renames `minimumSeverity:` maps to `failOn:`, and removes `allowlists.secretPreviews`, empty `minimumSeverity:` placeholders and the 15 retired rule IDs. It refuses to empty a non-empty `rules.select`, and legacy config errors suggest it.
- **`analyse --migrate-baseline <old> --generate-baseline <new>`.** Carries 0.5 reviews into a separate v3 file and leaves the original untouched, refusing same-path, symlink or hardlink targets. Generating at `gruff-baseline.json` refuses to overwrite a non-v3 baseline without `--force`, and the JSON `baseline` section publishes the nine cross-port fields (`applied`, `entries`, `generated`, `newFindings`, `resolvedFindings`, `source`, `suppressedFindings`, `unchangedFindings`, `path`).
- **`sensitiveExclusions`.** Hides one reviewed sensitive-data finding by exact rule ID, project-relative path, optional `symbol` and required `reason`. A glob, wildcard, `message_contains` or `value` key, a non-sensitive rule, an absolute or `..` path, an empty reason or a duplicate scope exits `2`. Every entry, matched or not, publishes an audit row in JSON `suppressions[]`, text, HTML and Markdown. `exclude` and `sensitiveExclusions` now apply before baseline matching, so excluded findings no longer mark reviewed baseline rows as resolved.
- **Inline lint and zizmor suppressions.** Rust `allow`/`expect` for `clippy::too_many_lines`, `clippy::too_many_arguments`, `clippy::cognitive_complexity`, `dead_code`, `unused` and `clippy::disallowed_names`, and workflow `zizmor: ignore[unpinned-uses]` / `ignore[dangerous-triggers]` comments suppress matching findings, each counted as an `inline` row and as SARIF `inSource`.
- **`test-quality.duplicate-test-body`, on by default.** Reports three or more tests in one module, each at least four statements long, whose bodies differ only in literals, and suggests a table-driven loop.
- **`deepScanBudget` and `--deep-scan-budget LINES:BYTES|off`.** Rust files over 20,000 lines or 2,000,000 bytes skip syntax-tree analysis but keep size and sensitive-data checks, with a non-fatal `bounded-deep-scan` diagnostic.
- **Configurable entropy thresholds.** `rules.sensitive-data.high-entropy-string.thresholds` takes `minLength` (1-65535, default 32) and `entropy` (default 4.2).
- **Scoring and catalogue detail.** Envelopes publish `score.evaluatedFiles` and `score.scoredPillars`, and `list-rules` shows reviewed false-positive shapes and mitigations for every medium- and low-confidence rule.

### Changed

- **Security and sensitive-data rules skip test, fixture and example files.** Every security rule (including security-pillar `dependency.*` and `ci.*`) and every sensitive-data rule except `sensitive-data.pii-test-fixture` skips directories named `test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures` or `examples` (any case) and test filenames (`*_test.go`, `test_*.py`, `*_test.py`, `*Test.php`, `*.test.*`, `*.spec.*`), counting each skip as a `source: "built-in"` audit row. **The trade-off is deliberate: a real vulnerability or credential committed under those paths is no longer reported.**
- **Vendored, built and minified files are skipped.** `vendor`, `vendors`, `third_party`, `third-party`, `bower_components` and `dist` at any depth, and `*.min.*` files, are skipped even under a `.gitignore`; pass `--include-ignored` or name the file to scan it.
- **`sensitive-data.high-entropy-string` is quieter.** It skips nine package-manager lockfiles (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`, `Cargo.lock`, `go.sum`, `uv.lock`, `poetry.lock`) that other secret rules still scan, needs one letter and one digit instead of upper, lower and digit (+5 corpus findings), and ignores public PEM blocks and whole-value public formats such as `./.hidden/...` paths, GitHub commit references and UUIDs.
- **Sample values and AWS session keys.** Twenty vendor-documented sample values, such as AWS example keys and the jwt.io sample token, no longer report when matched whole. `sensitive-data.aws-access-key` now also reports temporary `ASIA` keys and ignores all-`X` placeholders.
- **Size rules count code lines and report in two bands.** `size.function-length`, `size.file-length` and `test-quality.long-test` (from the first assertion) skip blank lines, comments and attributes, with thresholds unchanged (50, 1000 and 120), and `size.file-length` reports inline `#[cfg(test)]` modules separately. Below 1.5x the limit, `size.*` and `complexity.*` findings are advisory (`limitBand: "lower"`); at 1.5x or more they keep their severity (`limitBand: "upper"`).
- **Complexity is counted on the syntax tree.** A `match` counts once and `?` adds nothing, and `complexity.cognitive` no longer charges nesting for an early-exit guard or a match arm.
- **Function findings point at the `fn` line** instead of the first doc comment or attribute, so the line-sensitive `fingerprint` moves; baselines are unaffected.
- **Documentation-rule messages say what's missing.** `docs.missing-param-doc` names every undocumented parameter, `docs.missing-public-doc` adds `"Also say ..."` for parameters, return value and errors, and `docs.missing-return-doc` skips `-> ()` and `-> !` and accepts getter and conversion summaries.
- **Precision fixes.**
  - `dead-code.unused-private-item-candidate` reads `{ident}` and `{ident:...}` captures in `format!`, `println!` and the other standard formatting macros.
  - `naming.short-variable` accepts `at`, `by`, `on`, `to` and `up`.
  - `waste.unwrap-expect` skips Cargo-set variables in `build.rs`, single-literal `CString::new`, `Regex::new`, `Url::parse` and address `from_str`, and, in full scans, `tests.rs` modules gated by `#[cfg(test)]`.
  - `security.unsafe-block` reads the whole comment block above `unsafe` for `SAFETY`.
  - `security.process-command` accepts fixed string-literal argument arrays and bare programs that only set a working directory.
  - `security.github-actions-broad-permissions` skips a single concrete job scope, `security.hardcoded-bind-all-interfaces` skips CIDR comparisons and client-only bindings, and `security.template-injection-xss` skips Axum handlers that format only a payload-free `Debug` enum.
  - `security.github-actions-unpinned-action` exempts `actions/*` and `github/*` (474 -> 271 on the corpus), and `security.github-actions-secrets-in-pr` reports only `pull_request_target` and skips `secrets.GITHUB_TOKEN` (7 -> 0 on the corpus).

### Fixed

- **Relative paths resolve from the launch directory.** `--config`, `--baseline` and `--generate-baseline` are read relative to where you run gruff-rs (a discovered `.gruff-rs.yaml` is still read at the project root), errors name files as typed instead of by host path, and a broken `--config` with an out-of-root target exits `2` instead of panicking with exit `101`.
- **Nested Git repositories stay separate.** Project-root discovery stops at a `.git` directory or file, so a nested repository no longer picks up an ancestor's config or `.gitignore`.
- **An unreadable scope or empty `--changed-ranges` fails closed.** `analyse` and `hook` exit `2` with one `changed-region` diagnostic and no findings.
- **`#` symbols no longer abort baselines.** Raw identifiers normalize (`r#match` -> `match`) in baseline identities and SARIF fingerprints, so regenerate once if affected; other `#`-bearing symbols drop only that finding's identity.
- **Seven Rust false-positive fixes (11-repository corpus 31,710 -> 29,338 findings)** in `error-handling.unimplemented-placeholder`, `docs.missing-return-doc`, `test-quality.should-panic-without-expected`, `security.unsafe-block`, `docs.weak-safety-rationale`, `docs.commented-out-code` and the two `dead-code.*` rules (for example, serde helper attributes now count as uses).
- **Selectors and private keys.** `--include-rule`/`--include-pillar` override config `rules.ignore`, `--show-*`/`--hide-*` reject unknown rules and pillars with exit `2`, and `sensitive-data.private-key` keeps reporting bare headers and truncated or escaped keys.

### Known Limitations

- **Baseline migration keeps a review only when its finding's message is unchanged.** A 0.5 review whose finding changed wording or measured value in 0.6, as `docs.missing-public-doc` and `size.function-length` messages often did, comes back as new and needs reviewing again.
- **`security.process-command` import resolution has no cross-port regression suite.** Telling `clap::Command` from `std::process::Command` (1,265 -> 6 findings on `clap`, measured 2026-08-12) ships without one; the suite is deferred past 0.6.0.

## v0.5.0 - 2026-08-16

0.5.0 retunes rule families against real Rust idiom and measured corpus noise, replaces secret and PHI previews with markers, moves the action to `argv` with a pinned verified install, and upgrades the agent harness to goat-flow 1.15.1.

- **`security.process-command` requires std provenance.** Third-party `Command` types and comment examples stay quiet; clap drops 1,265 findings to 4.
- **GitHub `uses:` findings follow step structure.** Unpinned-action checks read `jobs.<job>.steps`, `runs.steps`, and a job's own reusable-workflow `uses:`, not a nested `with` value.
- **Pull-request gating reads the top-level `on` mapping.** A `with:` input or matrix key named `pull_request` no longer fakes a trigger on a push-only workflow.
- **Quoted `"on":` keys and quoted event names count as triggers.** YAML 1.1 reads bare `on` as a boolean, so linters quote it and those workflows were invisible.
- **Remote-shell findings require the payload to reach the shell.** A pipe still reports; `;` and `||` report only when the interpreter reads a path the downloader wrote.
- **A `permissions:` key inside a step is an action input, not a grant.** `with: permissions: write-all` stays silent while a workflow-level grant and a job's `write-all` still report.
- **Quoted step keys are read like plain ones.** `- "uses":` and `- "run":` reach the pinning, remote-shell, and event-interpolation checks.
- **Block headers carrying an indentation indicator open a run block.** `run: |2` and `>2-` keep their shell lines in scope instead of skipping the whole step.
- **Container images must name a digest.** `docker://alpine:latest` reports as unpinned; a `docker://image@sha256:...` reference stays exempt.
- **Secret expressions match without interior whitespace.** `${{secrets.TOKEN}}` gates pull-request secret exposure like `${{ secrets.TOKEN }}`.
- **Lock guards taken from struct fields report.** `self.state.write().await` held across an await reports; I/O and domain `read`/`write` receivers stay silent.
- **Root-qualified process constructors report.** `::std::process::Command::new` names the standard-library type, while `vendor::std::process::Command` still does not.
- **Release setup rejects unpublished identities.** The action takes only core `X.Y.Z` versions and stops when actionlint's SHA-256 check fails.
- **`test-quality.unwrap-in-test` is off by default.** Still Advisory when enabled; baselines lose its findings, 622 in clap and 773 in tokio.
- **`naming.short-variable` skips narrow Rust idioms.** Loop and closure bindings and `cx: *Context` parameters stay quiet; tokio drops 1,584 to 881.
- **Agent harness upgraded to goat-flow 1.15.1.** Agent surfaces, skill docs, and managed hooks move to its templates, retiring three local hotfixes.
- **`goat-flow-allow-secret` survives the upgrade.** Both scan paths honour it again, after CR stripping so a Windows-edited marker still counts.
- **The allow marker exempts secrets only.** No other form counts, not `gitleaks:allow`, and a conflict marker carrying it still blocks the turn.
- **Unreadable changed files block the turn instead of passing as clean.** The scan reports `scan incomplete`; oversized and binary paths block too.
- **Preflight names skipped checks in its success line.** The line quoted as gate evidence carries the skip count, so green cannot mean full coverage.
- **Permission rules and hook repairs are gated.** Preflight fails on a lost `Read`/`Edit` deny pair, an inert rule form, or one of six hook repairs.
- **Managed skill-doc repairs are gated too.** Preflight asserts the analyzer playbook's `bin/<target>` probe and its `analyse --help` guidance.
- **`.goat-flow/security-policy.md` states this repository's boundaries.** Each entry names the architecture section, ADR, or footgun that decides it.
- **Codex denies every non-sample env-file variant.** The workspace profile denies `**/.env*` for direct file tools and reopens only `.env.example`.
- **Claude denies every non-sample env-file variant too.** Paired `Read(**/.env*)` and `Edit(**/.env*)` denies refuse `.env.qa` and `.env.bak`.
- **Claude permission wording matches current tool semantics.** An `Edit` deny covers every file-writing tool, so `Read` and `Edit` pairs suffice.
- **Native Windows action paths.** `working-directory` and `output-file` accept a drive root or UNC share; a drive-relative `C:crate` is rejected.
- **`security.sql-dynamic-query` reads SQL shape, not words.** An all-interpolated `SELECT` with no `FROM` reports; prose and non-SQL DSL stay quiet.
- **Unused private functions report even when generic.** `fn helper<T>(..)` and `fn helper<F: Fn()>(..)` counted as their own reference; rust-clippy rises from 3,293 to 3,630.
- **API-key detection skips hyphenated prose.** The `sk-` arm had no left boundary, so `risk-of-script-injections` matched; real keys still report.
- **Annotated deserialization sinks report.** `security.unsafe-deserialization` matches `serde_yaml::from_str::<Config>(..)` in all four families.
- **Split download-to-shell pipelines report.** A `curl` and its `bash` on separate block-scalar lines are joined; a trailing `||` ends the join.
- **Stop-hook scan bypass closed on both dispatch paths.** An added line whose own text starts with `++` is no longer skipped as a file header.
- **Release reruns fail closed on an existing draft.** The workflow contract rejects `--clobber`, release deletion, and existence-probe gating.
- **file-length: 1000 substantive lines at error (family ratification).** Blank and comment-only lines are free, replacing the 600-line warning.
- **Zero-payload sensitive metadata markers.** JSON, SARIF, and hook findings serialize detector-owned markers instead of secret or PHI previews.
- **Narrower lock-across-await signal.** I/O and domain `.read()`/`.write()` no longer read as guards; zero-arg calls need local lock evidence.
- **Wrapper normalisation skips unknown options.** `watch` and `parallel` now match `xargs`, so no destructive payload hides from the deny hook.
- **Action metadata keys are not executable steps.** `run:` is read structurally like `uses:`, so a top-level `run` input is not scanned as shell.
- **Risk-based network-security test scans.** Executable Rust tests keep bind-all and SSRF findings; scoped mitigations replace blanket suppression.
- **Block rustdoc and function-length precision.** Doc rules accept outer `/** */` comments; `size.function-length` excludes rustdoc and attributes.
- **Structured composite-action arguments.** The action accepts newline-delimited `argv`, rejects legacy `args`, and contains paths in the workspace.
- **Explicit composite-action security coverage.** Supplied `action.yml` files now get event-interpolation, remote-shell, and full-SHA checks.
- **Inert Markdown finding fields.** Rule IDs and paths use safe code spans and messages escape as text, so untrusted values cannot inject markup.
- **SAFETY rationales follow Rust conventions.** `security.unsafe-block` matches `SAFETY:`, `Safety:`, and `safety:`; tokio drops 704 to 493.
- **Exact, verified composite-action install.** The action pins an exact binary version, verifies the SHA-256 sidecar and archive members.
- **Verified five-platform release candidates.** A non-publishing workflow binds commit and package to Linux, macOS, and Windows archives.
- **Pinned, least-privilege release execution.** Workflows pin full SHAs and exact tool versions, and grant write only for final publication.
- **Accurate secret-preview suppression guidance.** Mitigations name the accepted `allowlists.secretPreviews` key; `secret_previews` stays rejected.
- **Visible accepted-abbreviation contract.** `gruff-rs init` explains that `allowlists.acceptedAbbreviations` replaces the built-in list.
- **Validated rule relationships.** Registries reject related-rule links that do not resolve, and `security.process-command` links to a shipped rule.
- **Exact documentation drift checks.** Preflight derives rule and pillar counts plus release examples from the catalogue and Cargo metadata.

## v0.4.0 - 2026-06-14

0.4.0 is a precision, correctness, and runtime-efficiency release for hook-facing scans. It keeps the report schema stable, makes partial-context analysis safer, tightens high-noise rules found by external scans, and retires two default rubrics that could not be made precise enough for agent hooks.

- **Partial-context dead-code safety.** Project-level dead-code findings are held back when a scan doesn't cover the whole Rust tree; a diagnostic points to a full scan.
- **Sharper security and secret rules.** Dynamic SQL findings now require a real SQL keyword; high-entropy checks skip inert text (integrity hashes, base64 alphabets, slugs, model IDs) but still flag real secrets.
- **Hook and Rust-pipeline efficiency.** Hook diff analysis avoids duplicate work, batched Git export cuts overhead, and rule dispatch skips disabled families sooner.
- **Non-UTF-8 text robustness.** Broad scans skip invalid (non-UTF-8) text with a diagnostic instead of failing; named and security-relevant files stay visible.
- **External-scan false-positive fixes.** Dead-code skips exported/plugin/allowed items; path-traversal needs filesystem-join evidence and honors sanitizers; lock-across-await ignores immediate extraction.
- **Removed two noisy default rules:** `modernisation.public-field` and `test-quality.no-assertions`. Public contract fields and harness-style tests need design intent the analyzer can't reliably guess.
- **Kept `security.path-traversal-candidate` on by default.** A review found no reason to weaken it; wording or metadata may still change without cutting coverage.
- **Rule catalogue 87 → 85.** The two retired IDs are gone from `list-rules`, config, docs, and output; schema versions and finding identities are unchanged.

## v0.3.0 - 2026-06-09

0.3.0 makes gruff easier to adopt and sharpens its rules: a new `hook` command that speaks the cross-analyzer `gruff.hook.v1` contract, tri-state baselines, count-based gates, a "fail-on-new" mode, eleven new security/secret rules, and four low-value rubrics dropped. JSON stays additive; new gates are opt-in.

- **New `hook` command.** `gruff-rs hook --format json` emits the cross-analyzer `gruff.hook.v1` contract — render-ready findings (`file`, `scope`, `stableIdentity`, non-null `remediation`, `metadata`) plus `suppressed.count`, `ignored.paths`, and `config`; `--capabilities` advertises support.
- **Changed-region hook fairness.** `line`/`symbol` findings stay scoped to changed ranges; `file`/`project` findings are dropped and counted in `suppressed.count` instead of leaking via synthetic anchors.
- **Native new-only hook.** `hook --baseline`/`--diff <ref>` surface only findings new vs. the base, with count-based suppression so a newly added duplicate still shows. `--diff` runs Git, so it needs the hidden `--diff-git-unsafe` opt-in (per ADR-019).
- **Additive finding enrichment.** Findings gain `scope`; threshold rules emit `metadata.measured`/`threshold`/`unit`/`direction`. File/project stable identities are value-independent; fingerprints and baselines unchanged.
- **Changed-region scoping for `analyse`.** Limit findings to changed lines via `--diff-patch`/`--changed-ranges` (no Git) or `--since`/`--diff` (Git, needs `--diff-git-unsafe`).
- **`paths.ignore` applies everywhere** — the walk, explicit file args, and diff modes — so a hook can't flag a deliberately-ignored file.
- **New `check-ignore` command.** Reports whether gruff would ignore a path and why, matching `git check-ignore` exit codes.
- **Tri-state baselines.** Findings are labelled `new`/`unchanged`/`resolved`; the default list is unchanged.
- **Count-based gates + `--fail-on-new`.** A `gate:` block caps findings by count (e.g. "10 warnings, no errors"); `--fail-on-new` gates only on findings new since the baseline.
- **Nine new security rules** — five GitHub Actions checks plus SSRF, unsafe-deserialization, XXE, and template/XSS; `severity:` overrides now apply to security/dependency rules.
- **Two new secret checks** — `phi-pattern` (health IDs) and `gcp-service-account-key`, with wider token coverage. Output stays redacted.
- **Removed four low-value rubrics:** `complexity.npath`, `metrics.halstead-volume`, `metrics.maintainability-pressure`, and `design.god-function`.
- **Sharper, quieter rules** — dead-code now flags unused private `const`s/`static`s/type aliases (skipping cfg/test/trait-impl); complexity ignores comments and `?`; `parameter-count` 5 → 7.
- **Rule catalogue 80 → 87** (four removed, eleven added); `waste.unnecessary-clone-candidate` ships disabled. Schemas, rule IDs, and fingerprints unchanged.
- **JSON `file` alias.** `analyse --format json` emits canonical `findings[].file` (and `score.topOffenders[].file`) alongside the deprecated `filePath`.

## v0.2.0 - 2026-05-28

The first `0.2.x` release: cross-port ergonomics plus schema and CLI-default changes held for a major bump. See `UPGRADING.md` to migrate from 0.1.x.

- **Breaking: `analyse --fail-on` now defaults to `advisory`** (was `error`) - restore with `--fail-on error` or `minimumSeverity.analyse: error`.
- **Breaking: `.gruff-rs.yaml` requires `schemaVersion: gruff-rs.config.v1`** - configs without it are rejected; `init --force` adds it.
- **Breaking: JSON schemas bumped to v2** (`gruff.analysis.v2`, `gruff.summary.v2`) with additive fields; v1 carries forward, baseline and SARIF unchanged.
- **Per-rule scoring opt-out** - `excludeFromScore: true` keeps a rule's findings visible but drops its score penalty.
- **Per-rule deltas in baseline/diff scans** - reports show top improved/regressed rules; JSON adds `perRuleDeltas[]`.
- **`list-rules <rule_id>` detail card** - defaults, options, escape hatches, false-positive shapes, and related rules.
- **`stableIdentity` on every finding** - a line-insensitive hash so external diff tools match findings across edits; `fingerprint` stays line-sensitive.
- **Per-subcommand `--fail-on` defaults** via a `minimumSeverity:` block for `analyse` and `report`.
- **Richer summary JSON** - `pillars[]` carries nine fields for every pillar; `topRules[]` gains severity, confidence, and a description.
- **Markdown and HTML reports gain a pillars table** - seven columns; HTML drops its card grid for it.
- **Triage hint** - text scans past 50 findings point at `summary --top 20`.
- **Escape-hatch hints in eleven remediations** - each names the relevant `.gruff-rs.yaml` knob.
- **`docs.missing-*` reworded for agents** - ask for a brief intent line, not a stub doc comment.
- **Default `accepted_abbreviations` grows 6 → 16.** Upgrade note: the loader replaces (not merges) the list, so run `init --force` to pick up the new ones.
- **Twelve rules ship false-positive metadata** (`false_positive_shapes`, `related_rules`).
- **Determinism and correctness fixes** - stable diagnostic ordering, finding-sourced summary severity, and de-duplicated baseline deltas.
- **Internal refactors** - shared single sources for pillar labels/digests; v2 shape aligns with the `gruff-go`/`-ts`/`-py`/`-php` ports.

## v0.1.1 - 2026-05-24

Ten new default-on rules, the `gruff-rs init` scaffold, broader `paths.ignore` defaults, and split-out docs.

- **Ten new default-on rules** (67 → 77) - four `modernisation.*` lints, four `docs.missing-*` rules, `security.path-traversal-candidate`, and `test-quality.should-panic-without-expected`.
- **`gruff-rs init` scaffold** - writes a default `.gruff-rs.yaml`, preserving custom `paths.ignore`.
- **`security.path-traversal-candidate` precision guards** - six guards (typed-path args, validate-then-trust, sanitizer calls, …) cut false positives.
- **`modernisation.manual-contains` tightened** - matches only deref/RHS-ref shapes; bare `|x| x == y` is skipped.
- **`docs.missing-param-doc`/`-return-doc` skip bridge functions** - `#[tauri::command]`, `#[wasm_bindgen]`, `#[pyfunction]`, etc.
- **Broader `paths.ignore` defaults** - skips agent/CLI dirs (`.claude/`, `.codex/`, `.goat-flow/`, …) and lockfiles.
- **CLI and dependency tooling** - a `--baseline` path option and `dependency-{install,update}.sh` that auto-install `cargo-audit`.
- **Documentation pages** - separate guides for CI, config, the dashboard, output formats, and releases.
- **Calibration matrix 77/77 and internal refactors** - every rule has positive/negative cases (dogfood 100/A); rule files split for size, helpers renamed to predicate form.

## v0.1.0 - 2026-05-23

First public release. Deterministic, schema-versioned quality analyzer for Rust projects; single-binary CLI you can drop into CI.

- **Commands** - `analyse`, `report`, `summary`, `list-rules`, `dashboard`, `completion`.
- **Output formats** - text, JSON (`gruff.analysis.v1`), SARIF 2.1.0, HTML, Markdown, GitHub annotations, hotspot.
- **Default-on rules across eleven pillars** - complexity, dead-code, design, documentation, maintainability, modernisation, naming, security, sensitive-data, size, test-quality.
- **`.gruff-rs.yaml` config** - selectors, thresholds, allowlists, custom regex rules, and report-level exclusions.
- **Baselines and patch-diff filtering** - for incremental adoption against an existing codebase.
