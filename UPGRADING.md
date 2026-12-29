# Upgrading

`gruff-rs` follows SemVer with one explicit caveat: the `0.9.x` line is
"mostly stable", which means the surface listed below is locked across `0.9.x`
releases, but the surrounding edges may evolve.

## Refresh your config after upgrading

Save a copy of `.gruff-rs.yaml` before running `gruff-rs init --force`. Review the diff and the list of removed settings. The command keeps your ignored paths and settings that differ from the installed defaults. It removes matching values, including any you pinned deliberately. Add those pins back if you want to keep them across future upgrades.

Older starters can still pin a previous default. To adopt a changed default, delete the old override and run `gruff-rs analyse .` to review the effect. If the rule has no other settings, delete its whole entry.

For legacy YAML, run `gruff-rs migrate-config --config .gruff-rs.yaml --output gruff-rs.migrated.yaml` first. Review the new file before replacing the original. To roll back, restore the original file and the version of Gruff that read it.

## What is stable across `0.9.x`

These will not change in a `0.9.x` release without a bump to `0.10.0`:

- **Rule ids.** `security.process-command`, `dead-code.unused-private-function`,
  `complexity.cognitive`, etc. Baselines key on these.
- **Finding identities.** The `gruff.baseline.v4` identity inputs (tool language,
  rule id, project-relative path, and subject), which baselines and SARIF
  `partialFingerprints.gruffFingerprint` use, and the hash inputs and
  serialisation of `findings[].fingerprint` (JSON).
- **JSON schema version.** `schemaVersion: "gruff.analysis.v3"` and the
  documented top-level fields (`tool`, `run`, `paths`, `summary`, `score`,
  `findings`, `diagnostics`, `suppressions`, plus `baseline` and `extensions`
  when a baseline or comparison context is active).
- **Config schema version.** `schemaVersion: "gruff-rs.config.v1"` is
  required on every `.gruff-rs.yaml`. Configs without it are rejected at
  load time; run `gruff-rs init --force` to regenerate.
- **SARIF surface.** SARIF 2.1.0 contract: rule descriptor shape, result
  shape, suppression kind for config-derived exclusions, `partialFingerprints`
  key.
- **Config root keys.** `paths`, `allowlists`, `rules`, `custom_rules`,
  `exclude`, `sensitiveExclusions`, `failOn`, `minimumSeverity` (the scalar
  display floor), `deepScanBudget`, and `gate`. Unknown keys continue to fail
  closed.
- **Exit codes.** `0` clean, `1` finding at the `--fail-on` threshold, `2`
  fatal diagnostic (parse error, missing path, etc).

## What changes in `0.9.0`

Your config from `0.8.0` still loads, and the JSON report and hook schema names stay the same.

1. **BREAKING: new baselines use `gruff.baseline.v4`.** Version 0.9.0 still reads your Rust `gruff.baseline.v3` file, but it refuses to replace that file, even with `--force`. A gate such as `--fail-on-new` can fail on the first scan if a review has to be checked again. [Save the new file separately](#upgrade-a-rust-v3-baseline). A few code-scanning alerts can also close and reopen once.
2. **Trait methods need documentation.** The documentation rules also check the methods that a trait declares, which can add many findings. If you use a baseline, review them and save it again.
3. **A bare `--generate-baseline` saves at the project root.** To keep saving in the current directory, type `--generate-baseline gruff-baseline.json`.
4. **A narrower scan can't replace a baseline.** `analyse --generate-baseline` exits with code `2` if it would drop reviews that it did not check. Repeat the original scan, or pass `--force` to drop them.

Install `0.9.0` with `cargo install gruff-rs --locked --version 0.9.0 --root ./.cargo-tools`.

### Upgrade a Rust v3 baseline

Gruff numbers functions that share a name, so that a review of one never covers another. A warning on something else with the same name, such as a variable, used to take one of those numbers. A method that a trait declares had a number only while it had a warning. When you fixed such a warning, a reviewed function could come back as new, or its review could cover the wrong function. Version 0.9.0 numbers functions first and always counts trait methods.

A v3 file does not say which numbers these took. If they may have moved the numbers of a name, Gruff shows every review of that name as new and reports `baseline-review-required`. It never counts those reviews as resolved. All other reviews still apply. Gruff cannot detect one case: if a public module without documentation has the same name as a function, check the reviews of that name yourself.

1. Run `./.cargo-tools/bin/gruff-rs analyse .` and review any findings that come back.
2. Save to a new file. This accepts every current finding, so fix the ones you do not accept first.

   ```bash
   ./.cargo-tools/bin/gruff-rs analyse . --generate-baseline gruff-baseline.v4.json
   ```

3. Make the new file the default. Keep the old one, because 0.8.0 cannot read v4.

   ```bash
   mv gruff-baseline.json gruff-baseline.v3.json
   mv gruff-baseline.v4.json gruff-baseline.json
   ```

To roll back, reinstall 0.8.0 and move the v3 file back to its old name.

## What changes in `0.8.0`

Your config and `gruff.baseline.v3` baseline from `0.7.0` still load, and JSON schema names stay the same.

1. **BREAKING: Git diff hooks skip untracked files.** `hook --diff` with a ref, `staged` or `unstaged` no longer checks them, so a hook that failed on a new file can now pass. Use `--diff working-tree` to include them.
2. **BREAKING: some file names stop a scan.** A source path that starts with a drive prefix such as `C:`, contains a literal backslash on Linux or macOS, or is not valid UTF-8 exits with code `2`. Rename the file or exclude it with `paths.ignore`.
3. **BREAKING: links out of the project stop a scan.** Naming a linked directory with source files outside the project exits with code `2`. With `--diff`, a linked file does too. Pass the real path instead.
4. **BREAKING: moved files are checked in full.** `analyse --diff` and `analyse --since` report every finding in a file that you move or rename without editing, so a gate that used to pass can now fail. If you use a baseline, regenerate it after the move to accept the old findings.
5. **BREAKING: a changed-line run can't save a baseline.** `analyse --generate-baseline` exits with code `2` with `--diff`, `--diff-base`, `--diff-patch`, `--since` or `--changed-ranges`, because it would drop every review outside the changed code. Save from a run without those options.
6. **A reversed patch exits with code `2`.** `--diff -` refuses the output of `git diff -R`, because its line numbers may not match your files. Pipe the patch without `-R`, or swap the two revisions. Gruff cannot recognise a reversed patch made with `--no-prefix`.
7. **Two more kinds of patch exit with code `2`.** `--diff-patch` and `--diff -` refuse a patch that names an added or deleted file without its content, as `git diff -D` does for deletions. They also refuse a patch made with `diff.mnemonicPrefix`. Pipe the patch without `-D`, and with `--src-prefix=a/ --dst-prefix=b/`.
8. **A source file with a NUL byte fails a diff scan.** `analyse --diff` and `analyse --since` now read files that Git marks as binary, and exit with code `2` for one that contains a NUL byte.
9. **Another Gruff tool's baseline is kept.** `analyse --generate-baseline` exits with code `2` if the file you save to was written by another tool, such as gruff-ts. Choose another file name, or pass `--force` to replace it.
10. **A failed scan saves no baseline.** If a file does not parse, `analyse --generate-baseline` exits with code `2` and writes nothing. Fix the file or add it to `paths.ignore`, then save again.
11. **`migrate-config` rejects repeated keys.** Remove duplicate keys from the old config before you run it. Scans still use the last value.

Install `0.8.0` with `cargo install gruff-rs --locked --version 0.8.0 --root ./.cargo-tools`. To go back, install `0.7.0` the same way and restore the config and baseline you had before the upgrade.

## What changes in `0.7.0`

`0.7.0` keeps every `0.6.0` file format: `gruff.analysis.v3`, `gruff.summary.v3`, `gruff.baseline.v3`,
`gruff.hook.v2` and `gruff-rs.config.v1` are unchanged, and a `0.6` baseline loads as it is. The
changes that can alter a run are:

1. **two rules are removed** — `ci.github-event-shell-interpolation` and `security.sql-dynamic-query`.
   Naming either in the config, `--include-rule` or `--exclude-rule` exits `2`. See
   [Rules retired in `0.7.0`](#rules-retired-in-070).
2. **five security rules run by default again** — `security.github-actions-broad-permissions`,
   `security.hardcoded-bind-all-interfaces`, `security.process-command`, `security.ssrf-candidate`
   and `security.unsafe-deserialization`. A baseline made while they were off does not cover their
   findings, so they count as new.
3. **three security rules are new and on by default** — `security.timing-safe-comparison`,
   `security.jwt-verify-bypass` and `security.plaintext-transport-literal`.
4. **a suppression comment naming an unknown or retired rule warns** — the run reports a
   `suppression-unknown-rule` diagnostic and still passes, but `hook --fail-on-diagnostics` exits `1`.
5. **three inputs now stop the run with exit `2`** — a Rust file containing a NUL byte or brackets
   nested more than 256 levels deep reports a `parse-error`, and `analyse --diff staged` refuses a
   staged file that also has unstaged edits with a `changed-region` diagnostic.

Turn any rule off with `rules.<id>.enabled: false`. `CHANGELOG.md` lists the narrower rule changes.

## What changes in `0.6.0`

`0.6.0` is a coordinated family release: the same break lands in all five ports rather than one
at a time, so a project using more than one of them moves once. This port's recorded breaks are:

1. **baselines move to the family `gruff.baseline.v3` file, and every finding identity changes
   once** — A baseline row now stores one line-free identity and a count: sha256 over the tool
   language, native rule id, project-relative path, and a subject that is the symbol plus its
   declaration ordinal, or, when no symbol is named, the message with its measured values
   normalised. A `gruff.baseline.v1` file fails closed and names the migration command.
2. **sensitive-data findings can no longer be baselined** — A generated baseline counts them by
   rule under `sensitive.counts` and stores no row, path, or message for them, and a hand-written
   row cannot hide one.
3. **SARIF `partialFingerprints.gruffFingerprint` is the ratified identity, and a secret carries
   none** — Every existing alert closes and reopens once at this break, and each one then survives
   an ordinary edit. A sensitive finding publishes no `partialFingerprints` at all.
4. **every score changes — the family adopts one normalized scoring formula** — A pillar is now
   `floor + (100 - floor) / (1 + density / densityScale)`. Scores no longer track project size.
   The error weight rises from 8 to 12 and the advisory weight falls from 1.5 to 1; grade
   boundaries stay at A>=90, B>=80, C>=70, D>=60.
5. **the composite can be null, and so can a pillar or file grade** — `score.composite.{score,grade}`
   are `null` when the run evaluated nothing at all; every human view renders
   `Composite: n/a (nothing evaluated)`.
6. **`score.pillars[]` lists every rule-backed pillar and carries an `applicable` flag** — A
   reachable pillar that reported nothing is now visibly distinct from a pillar no rule can reach.
7. **machine JSON uses the family v3 contract** — `analyse` and `report` JSON emit
   `gruff.analysis.v3`; `summary --format json` emits `gruff.summary.v3`. Finding and
   score-offender `filePath` aliases and the top-level `suppressedCount` alias are removed; ignored
   paths move from `paths.ignoredPathDetails` to `paths.details`; Rust-only finding scope and
   per-rule deltas live under `extensions.rs`. Analysis JSON `findings[].fingerprint` and
   `stableIdentity` remain non-null on every finding (baselines and SARIF
   `partialFingerprints.gruffFingerprint` moved to the line-free durable identity in items 1 and 3
   above).
8. **default scans use the family fallback policy** — Non-VCS fallbacks defer to any governing
   `.gitignore`, match at any depth, committed control metadata stays scannable, and explicit
   supported files bypass Git and fallback exclusions. Rust retains `target`; VCS internals remain
   blocked even with `--include-ignored`.
9. **the per-command exit gate moves from `minimumSeverity:` to `failOn:`** — A `0.5` config
   carrying the per-command `minimumSeverity:` map is refused at load time with exit `2` and an
   error naming `failOn`, so every config that pinned a CI threshold fails until it is renamed.
   `minimumSeverity` still loads, but only as a scalar display floor that hides findings below
   one severity and changes no count, score, or exit code; `gruff-rs migrate-config` renames it.

10. **the agent-hook contract moves from `gruff.hook.v1` to `gruff.hook.v2`** — The payload's `contractVersion` changes and the envelope gains two required keys, `run` and `suppressions`. `run` carries the audit data a consumer needs to trust the verdict — mode, scope, the operands as given, `analysedFiles`, and the applied baseline — and `suppressions` carries one row per configured sensitive exclusion the run applied, `[]` when none are configured. The exits are ratified as three and no others: `0` when nothing reached the gate, `1` when something did under an explicit consumer request (`--fail-on`, `--fail-on-new`, or `--fail-on-diagnostics`), and `2` when the run could not happen. Update any consumer that validates the payload's key set; one that reads only the keys it needs is unaffected. The contract is `gruff-spec/contracts/core/hook.v2.json`, ratified 2026-09-06.

11. **`list-rules --format json` is an object carrying the rules under `rules`, and thresholds are
    a named knob map** — The catalogue was a bare array and is now `{"rules": [...]}`, the shape the
    other four ports publish. A rule's scalar `threshold` moves to `thresholds`, as
    `{"maxLines": 1000}` where gruff-go already names the knob and `{"threshold": 25}` where no port
    does, and a rule with no threshold publishes neither key. Read `.rules[]` instead of `.[]`, and
    a knob value instead of `.threshold`; `list-rules --selector`, `list-rules <id> --format json`,
    SARIF rule properties and `.gruff-rs.yaml` keys are unchanged.
12. **`sensitive-data.high-entropy-string` reports at warning** — A CI job that gated on `--fail-on error`
    and relied on this rule to fail it must lower the gate or set
    `rules.sensitive-data.high-entropy-string.severity: error`. The rule's two bars are now configurable
    under `thresholds:` as `minLength` and `entropy`; the defaults, 32 and 4.2, are unchanged.
13. **a raw identifier's identity changes once** — A finding on a symbol such as `r#match` is now named
    `match` in its baseline identity and SARIF fingerprint. Such findings could not be baselined before, so
    regenerate the baseline once to review them.

14. **an empty `--changed-ranges` is refused instead of scanning everything** — `--changed-ranges=` asks for a scoped run and names no range, and it was read as "no filter": the run silently widened to the whole tree and exited `0`. It now exits `2` with one `changed-region` diagnostic and no findings, on analyse and on the hook. A caller that passes a computed range which can legitimately come back empty must skip the run rather than pass the empty value; the shipped goat-flow `gruff-code-quality` hook already does.

15. **`sensitive-data.high-entropy-string` no longer reports in package-manager lockfiles** — Nine lockfile names are skipped for that rule alone, at any depth, and each skip is published as an audit row carrying `source: "built-in"`. A project that relied on those findings loses them; every other sensitive-data rule still reads the file, so a credential pasted into a lockfile is still reported.

16. **`sensitive-data.aws-access-key` reports AWS session tokens** — The rule matched only the `AKIA` long-term prefix, so a temporary `ASIA` credential went unnamed. Both are reported now. A run that gates on this rule may see new findings where a session token is present in source.

17. **sensitive-data rules skip test, fixture and example files** — Every sensitive-data rule except `sensitive-data.pii-test-fixture` skips a file under a `test`, `tests`, `__tests__`, `spec`, `testdata`, `fixtures` or `examples` directory, or named like a test file, and publishes each skip as a counted `source: "built-in"` audit row. A real credential committed under one of those paths is no longer reported. The rest of this entry is in `CHANGELOG.md`.

18. **five rules are removed** — `dependency.path-source` (right on 0 of 13 judged findings), `error-handling.public-unwrap` (14 of 44), `security.path-traversal-candidate` (1 of 20), `sensitive-data.database-url-password` (0 of 25) and `sensitive-data.hardcoded-env-value` (0 of 25) were each right less than half the time in the 0.6.0 precision measurement. Config validation rejects unknown rule ids, so a `rules:` block, `rules.select`, `rules.ignore`, `exclude` or `sensitiveExclusions` entry that names one fails the run with exit `2` and prints a `gruff-rs migrate-config` hint. A config written by an earlier `init` lists every rule and so names all fifteen retired `0.5` rules (these five plus the ten retired in the coordinated `0.6.0` break): run `gruff-rs migrate-config --config <old> --output <new>` to drop them and any empty `minimumSeverity:` placeholder block (preserving the original file; migration refuses if stripping `rules.select` would empty a non-empty selection), or regenerate with `gruff-rs init --force`. A baseline row for a retired rule still loads, and its findings report as resolved. `--include-rule` and `--exclude-rule` reject retired or unknown rule IDs with exit `2`; update any CI commands that name them. The decision is ADR-024.

19. **three rules are off by default** — `ci.github-event-shell-interpolation`, `security.sql-dynamic-query` and `security.ssrf-candidate` were each wrong on all four judged findings, too few to delete on. Enable one with `rules.<id>.enabled: true`; `--include-rule` also turns one on, but narrows the run to the rules it names. A config written by an earlier `init` lists them as `enabled: true` and keeps them on. The decision is ADR-024.

20. **unit and never returns stop asking for a description, and three documentation rules widen by default** — `docs.missing-return-doc` no longer reports a function returning `()` or `!`, which removed 3 findings at the defaults on the 0.6.0 precision measurement's twelve Rust repositories. `docs.missing-param-doc` names every undocumented parameter in one message, and `docs.missing-public-doc` says what the rustdoc should cover. The `everyCallable` option is on by default for the three rules, including in a config written by an earlier `init`, which has no `options` entry; turning it on there added 25,316 `docs.missing-public-doc`, 1,862 `docs.missing-param-doc` and 1,563 `docs.missing-return-doc` findings, taking the total from 25,460 to 54,201, a little over twice as many. Set `rules.<id>.options.everyCallable: false` to keep a rule to public functions. The rest of this entry is in `CHANGELOG.md`.
21. **remaining `0.6.0` rule-default, severity, and confidence shifts** — All eight formerly-`error` `sensitive-data.*` rules (`api-key-pattern`, `aws-access-key`, `gcp-service-account-key`, `jwt-token`, `phi-pattern`, `pii-test-fixture`, `private-key`, `url-embedded-credentials`) now default to `warning` (override `severity: error` in `.gruff-rs.yaml` to retain `--fail-on error` blocking); `complexity.cyclomatic`, `security.process-command`, `security.unsafe-deserialization`, `security.github-actions-broad-permissions`, and `security.hardcoded-bind-all-interfaces` are off by default (set `enabled: true` to keep them on); `security.*` rules skip test, fixture, and example paths with counted `source: "built-in"` audit rows; ten rules recalibrated confidence against measured precision with catalogue confidence taking precedence on every built-in finding; and `test-quality.duplicate-test-body` is enabled by default (set `enabled: false` to opt out). Full details are in `CHANGELOG.md`.
22. **building from source requires Rust `1.90`** — `Cargo.toml` sets `rust-version = "1.90"`, so `cargo install gruff-rs --locked --version 0.6.0` fails on Rust `1.89` and earlier. To install 0.6.0, upgrade your Rust toolchain to `1.90` or newer.

Each entry above is the one this port's own `CHANGELOG.md` records; nothing here is a plan.

## What may change in `0.9.x` with deprecation

These can evolve inside `0.9.x` provided users get at least one minor release
of warning before the change lands:

- **New rules.** Default-on additions ship as new ids. Add `rules.ignore`
  entries or pin a baseline to absorb them.
- **Rule thresholds and severity defaults.** Tightened only with a deprecation
  notice in `CHANGELOG.md` and a release dedicated to the rebalancing.
- **New CLI flags and output formats.** Additions are non-breaking.
- **New SARIF properties** under `result.properties` or `rule.properties`.
  Additions only; existing keys keep their meaning.
- **Text/Markdown/HTML output formatting.** Cosmetic improvements may land
  without a deprecation window because they are not machine-consumed.
- **Dashboard UI.** The local dashboard is explicitly best-effort.

## What may change without warning

- **Pre-`0.9.x` behaviour.** Each earlier line had its own "mostly stable" tier.
  `0.2.0` collected the `0.1.x` breaking changes (analyse-default flip from
  `error` to `advisory`, required config `schemaVersion`, analysis JSON schema
  bump from `gruff.analysis.v1` to `gruff.analysis.v2`, `gruff.summary.v1` to
  `gruff.summary.v2`); `0.4.0` retired two default rules; `0.5.0` removed the
  composite Action's `args` input; `0.6.0` carried the breaks listed under
  [What changes in `0.6.0`](#what-changes-in-060); `0.7.0` removed two rules and
  turned eight security rules on by default; `0.8.0` carries the breaks listed
  under [What changes in `0.8.0`](#what-changes-in-080). Anything that existed
  only inside an earlier line and is not named under "What is stable across
  `0.9.x`" is not covered.
- **Internal Rust API.** `gruff-rs` is a binary crate; its library symbols are
  `pub(crate)` and intentionally not part of the public surface. Treat
  `gruff-rs` as a CLI, not a library dependency.
- **Performance.** Wall-clock and RSS will change as rules are added.

## Upgrade workflow (0.6.x → 0.7.0)

1. Read [What changes in `0.7.0`](#what-changes-in-070).
2. Install the new line:

   ```bash
   cargo install gruff-rs --locked --version 0.7.0 --root ./.cargo-tools
   ```

3. If the config names a retired rule, the first scan exits `2` and prints the migration command.
   Write the upgraded config to a new file so the original stays intact for rollback, review the
   diff, then move it into place:

   ```bash
   ./.cargo-tools/bin/gruff-rs migrate-config --config .gruff-rs.yaml --output .gruff-rs.0.7.yaml
   mv .gruff-rs.yaml .gruff-rs.0.6.yaml && mv .gruff-rs.0.7.yaml .gruff-rs.yaml
   ```

   `migrate-config` removes the two retired rule IDs and regenerates the YAML, so comments stay
   only in the original file. Remove either ID from any `--include-rule` or `--exclude-rule` in
   scripts and CI by hand.
4. Run `./.cargo-tools/bin/gruff-rs analyse .` and read the new security findings. Fix each one,
   review it into the baseline with `--generate-baseline`, or turn its rule off with
   `rules.<id>.enabled: false`.
5. If a hook or CI job passes `--fail-on-diagnostics`, clear each `suppression-unknown-rule`
   diagnostic by correcting or deleting the comment it names.

**Retreat path.** Pin the previous line —
`cargo install gruff-rs --locked --version 0.6.0 --root ./.cargo-tools` — and move the `0.6`
config back to `.gruff-rs.yaml`. A `0.6` baseline needs no change in either direction.

## Upgrade workflow (0.5.x → 0.6.0)

1. Read [What changes in `0.6.0`](#what-changes-in-060) and decide which breaks touch your project.
2. Install the new line:

   ```bash
   cargo install gruff-rs --locked --version 0.6.0 --root ./.cargo-tools
   ```

3. Upgrade an existing `0.5` configuration into a new file before scanning so the original stays
   intact for rollback:

   ```bash
   ./.cargo-tools/bin/gruff-rs migrate-config --config .gruff-rs.yaml --output .gruff-rs.0.6.yaml
   ```

   `migrate-config` renames a per-command `minimumSeverity:` map to `failOn:`, removes empty
   `minimumSeverity:` placeholders, deletes `allowlists.secretPreviews`, and strips all fifteen
   retired `0.5` rule IDs across `rules:`, `rules.select`, `rules.ignore`, `exclude`, and
   `sensitiveExclusions` (refusing if removing retired IDs would empty a non-empty `rules.select`).
   Review the diff, then replace `.gruff-rs.yaml` once satisfied, keeping the `0.5` file under
   another name for the retreat path:

   ```bash
   mv .gruff-rs.yaml .gruff-rs.0.5.yaml && mv .gruff-rs.0.6.yaml .gruff-rs.yaml
   ```

4. Carry a baseline forward rather than regenerating it, so previously reviewed findings stay
   reviewed. Run `gruff-rs analyse --migrate-baseline <old path> --generate-baseline <new path>`,
   the command the tool prints when it refuses a `0.5` baseline; the original file is preserved.
   The run exits `1` when the scan reports findings at your gate, and the new file is still
   written. A `0.5` baseline left at `gruff-baseline.json` stops `analyse`, `report`, and
   `summary` with exit `2`, so move the migrated file into place:

   ```bash
   ./.cargo-tools/bin/gruff-rs analyse --migrate-baseline gruff-baseline.json --generate-baseline gruff-baseline.v3.json
   mv gruff-baseline.json gruff-baseline.0.5.json && mv gruff-baseline.v3.json gruff-baseline.json
   ```

5. Re-run `./.cargo-tools/bin/gruff-rs summary .` and compare the finding count and grade with the
   one you had. Both are expected to move: every score changes at this release, the fallback policy
   changes which files are scanned at all, and a secret a `0.5` baseline suppressed is reported
   again. Read a difference against the breaks above before treating it as a regression.
6. Update JSON consumers to `gruff.analysis.v3`: read `findings[].file`, `paths.details`,
   `summary.suppressedFindings`, and `extensions.rs.topLevel.perRuleDeltas`.

**Retreat path.** Pin the previous line —
`cargo install gruff-rs --locked --version 0.5.0 --root ./.cargo-tools` — and keep the `0.5`
config and baseline files the migrations preserved. Move them back to `.gruff-rs.yaml` and
`gruff-baseline.json` before running `0.5` again.

## Upgrade workflow (0.4.x → 0.5.0)

`0.5.0` leaves rule ids, fingerprints, `gruff.analysis.v2`, `gruff-rs.config.v1`,
SARIF, and exit codes unchanged, so existing baselines and JSON consumers keep
working. Existing `.gruff-rs.yaml` files load as-is; no `init --force` is needed.
Four changes need action:

1. **The composite Action no longer accepts `args`.** Replace the free-form
   string with `argv`, one literal argument per non-empty line, and set an
   explicit `version:`. A non-empty `args` value exits with a migration error
   instead of running:

   ```yaml
   with:
     version: 0.5.0
     argv: |
       analyse
       .
       --format
       sarif
       --fail-on
       warning
   ```

   Pin the action to a full 40-character commit SHA; `latest` is rejected.
   `working-directory` and `output-file` must resolve inside
   `GITHUB_WORKSPACE`, including after symlink resolution.
2. **`size.file-length` is an error at 1000 substantive lines**, replacing a
   600-line warning. Blank and comment-only lines no longer count, so fewer
   files trip the rule, but one that does now fails a run gated on
   `--fail-on error` rather than warning. Override `threshold` or `severity`
   under `rules:` if the new default does not suit the project.
3. **Sensitive-data findings carry markers, not previews.** JSON, SARIF, and
   hook output serialise values such as `[redacted:private-key]`, so anything
   that parsed secret text out of a report now reads the marker.
4. **Markdown output escapes finding content.** Rule ids and paths render as
   code spans and messages escape Markdown and HTML structure, so untrusted
   values cannot add report blocks.

## Upgrade workflow (0.3.x → 0.4.0)

1. **Drop `modernisation.public-field` and `test-quality.no-assertions` from
   config.** Both rules were retired, and config validation rejects unknown
   rule ids, so a `rules.ignore`, `rules.<id>`, or `exclude` entry naming
   either one fails the run with exit `2` and an error naming the unknown rule
   id or selector. Their existing findings and baseline entries simply
   disappear.
2. **Rule catalogue 87 → 85.** Schema versions, rule ids, and finding
   identities are otherwise unchanged.
3. **Expect fewer findings.** Project-level dead-code findings are withheld
   when a scan does not cover the whole Rust tree, and the dynamic-SQL,
   high-entropy, path-traversal, and lock-across-await checks were narrowed.
4. **Non-UTF-8 files are skipped with a diagnostic** instead of failing the
   scan; named and security-relevant files stay visible.

## Upgrade workflow (0.2.x → 0.3.0)

`0.3.0` keeps every contract listed above — rule ids, fingerprints,
`gruff.analysis.v2`, `gruff-rs.config.v1`, SARIF, and exit codes are all
unchanged — so existing baselines and JSON/SARIF consumers keep working
without edits. The new surface is opt-in:

1. **Nothing is required for the bump.** Existing `.gruff-rs.yaml` files and
   `gruff-baseline.json` load as-is; no `init --force` needed.
2. **Four rubrics were removed:** `complexity.npath`,
   `metrics.halstead-volume`, `metrics.maintainability-pressure`, and
   `design.god-function`. Their findings and baseline entries simply disappear;
   drop any `rules.ignore` / `exclude` entries that named them.
3. **Eleven new rules** (nine security checks plus two secret checks) may
   surface new findings. Run
   `gruff-rs analyse <paths> --format json --no-baseline` to review, then
   regenerate the baseline to absorb them if desired.
4. **Two default changes:** `size.parameter-count` rose `5 → 7` (Clippy's
   default) and `waste.unnecessary-clone-candidate` now ships disabled —
   re-enable it under `rules:` if you want it.
5. **Optional new gates.** The `gate:` block (per-severity and total count
   caps) and `--fail-on-new` (gate only on findings new since the baseline)
   are both off unless configured.

## Upgrade workflow (0.1.x → 0.2.0)

1. **Regenerate `.gruff-rs.yaml`.** The config schema now requires
   `schemaVersion: gruff-rs.config.v1`. Back up your existing file, then run
   `gruff-rs init --force`. Your `paths.ignore` entries, `rules.<id>.enabled`
   overrides, and `minimumSeverity:` block (if present) are preserved; the
   header gets the new schemaVersion line.
2. **Re-read CI exit-code expectations.** `analyse --fail-on` now defaults to
   `advisory` (was `error` in `0.1.x`). Pipelines that previously relied on the
   binary default to allow advisory and warning findings will now fail. Either
   pass `--fail-on error` on the CLI or set `minimumSeverity.analyse: error`
   in `.gruff-rs.yaml`. `0.6.0` renames that per-command block to `failOn:`
   and refuses the old map at load time; see break 9 in
   [What changes in `0.6.0`](#what-changes-in-060).
3. **Re-baseline if you keep one.** `gruff-baseline.json` still uses
   `gruff.baseline.v1` (unchanged) so existing baselines still match. But the
   analyse output schema is now `gruff.analysis.v2`; consumers that validate
   the JSON `schemaVersion` field must be updated.
4. **Run `gruff-rs analyse <paths> --format json --no-baseline`** to see
   whether new default-on rules in `0.2.0` (or their tuned defaults) produce
   new findings. Regenerate the baseline if you want to absorb them:
   `gruff-rs analyse <paths> --format json --fail-on none --generate-baseline gruff-baseline.json`.
5. If a rule produces noise, prefer narrowing it (`rules.ignore`, scoped
   `exclude`, per-rule threshold override, `excludeFromScore` for visibility
   without scoring penalty) over disabling broadly.

## Rules retired in `0.7.0`

Run `gruff-rs migrate-config --config <old> --output <new>` to strip these, or remove their `rules:` blocks and any selector or exclusion entry naming them:

- `ci.github-event-shell-interpolation`
- `security.sql-dynamic-query`

Both are removed because none of their reviewed findings held up.

## Rules retired in `0.6.0`

The following rules are retired. Run `gruff-rs migrate-config --config <old> --output <new>` to strip them automatically, or remove their `rules:` blocks and any configured selector or exclusion entries naming them; configuration rejects retired IDs with a migration hint. CLI include and exclude selectors reject retired IDs. Existing baseline entries for those rules resolve.

- `concurrency.unbounded-channel`
- `dependency.path-source`
- `docs.stale-todo`
- `error-handling.public-unwrap`
- `modernisation.manual-is-empty`
- `naming.boolean-prefix`
- `naming.generic-function`
- `performance.clone-in-loop`
- `performance.format-in-loop`
- `security.path-traversal-candidate`
- `sensitive-data.database-url-password`
- `sensitive-data.hardcoded-env-value`
- `test-quality.conditional-logic`
- `test-quality.sleep-in-test`
- `waste.unreachable-code`

All 15 removals land in `0.6.0` because accepted precision measurements put each rule below the deletion line (the 10 coordinated removals plus the 5 Rust-specific removals in break 18 above). The conditional-logic rule was already off by default; explicit activation is now removed too.

## Opt-in security checks in `0.6.0`

`0.7.0` turns the four checks below, and `security.ssrf-candidate`, on by default again; see [What changes in `0.7.0`](#what-changes-in-070). The rest of this section describes `0.6.0` only.

`security.github-actions-broad-permissions` and `security.hardcoded-bind-all-interfaces` also require explicit opt-in after their bounded repairs. Their blind comparisons retained one and nine findings, all judged right, but fewer than ten is too little evidence to establish the floor. Enable each with `rules.<id>.enabled: true` or `--include-rule <id>` to retain its findings; a severity override alone does not enable it. Detector identities and existing suppression and baseline behavior are unchanged.

`security.process-command` and `security.unsafe-deserialization` no longer run by default because the 0.6.0 precision measurement leaves input provenance unresolved. To retain either check, set `rules.<id>.enabled: true` in your configuration or pass `--include-rule <id>`. A severity setting alone keeps the rule off; `--include-rule` also narrows the scan to selected rules. Both detectors and their IDs remain available. Cyclomatic complexity remains opt-in under its earlier decision.

## Reporting compatibility regressions

If a `0.9.x` upgrade silently changes a rule id, fingerprint input, exit code,
or JSON/SARIF field declared stable above, open an issue. Those are the
load-bearing contracts and breaking them inside `0.9.x` is a bug.
