# gruff-rs

[![Crates.io](https://img.shields.io/crates/v/gruff-rs.svg)](https://crates.io/crates/gruff-rs)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

`gruff-rs` is an opinionated quality analyzer for Rust projects. It scans Rust source, Cargo metadata, and common project files, then emits deterministic reports for terminals, CI annotations, SARIF consumers, static HTML, and a local dashboard. It is heuristic static analysis; run it beside Clippy, `cargo audit`, rustfmt, tests, and code review, not instead of them.

## Mission

gruff governs AI-generated code so a human who didn't write it can read, review, and trust it. Coding agents routinely produce code that superficially works while misunderstanding the requirement, and gruff exists to make that gap visible to a reviewer. Run as a coding-agent hook, it guides — or forces — the agent toward code a person can actually sign off on:

- **Verifiable** — legible enough that a reviewer can confirm it does what was asked.
- **Secure** — hardened where human review is weakest.
- **Genuinely tested** — tests that exercise the contract, not low-signal bloat or ceremony.

Doc comments are mandatory even on a private one-liner: forcing the agent to state intent, usage, contract, and failure behaviour in prose gives the reviewer something to check the implementation against. A mismatch between the doc comment and the code is the signal that a change needs a deeper look.

## Status At A Glance

<!-- gruff-docs:begin release-status -->

| Field | Value |
| --- | --- |
| Release line | Published `0.9.0` package line |
| Runtime | Cargo and Rust `1.90+` to install from crates.io |
| Package | `gruff-rs` on crates.io |
| Binary | `gruff-rs` |
| Rule catalogue | 73 rules across 11 pillars |
| Primary config | `.gruff-rs.yaml` (requires `schemaVersion: gruff-rs.config.v1`) |
| Analysis schema | `gruff.analysis.v3` |
| Baseline schema | `gruff.baseline.v4` for new saves, `gruff.baseline.v3` for older input |
| Severity gate | `--fail-on` with `none`, `advisory`, `warning`, `error`; per-subcommand defaults via `failOn:` in `.gruff-rs.yaml` |
| Dashboard | `127.0.0.1:8766` by default |

<!-- gruff-docs:end release-status -->

## Requirements

- Installing the crate requires Cargo and Rust `1.90` or newer.
- Git-backed diffs require `--diff-git-unsafe`. A patch piped to `--diff -` runs without Git.

## Install

Install into a repository-local tool directory:

<!-- gruff-docs:begin install-version -->

```bash
cargo install gruff-rs --locked --version 0.9.0 --root ./.cargo-tools
./.cargo-tools/bin/gruff-rs summary .
```

<!-- gruff-docs:end install-version -->

From a source checkout:

```bash
cargo install --path . --locked --root ./.cargo-tools
./.cargo-tools/bin/gruff-rs --help
```

**Windows (MSVC).** If `cargo install` reports `extra operand` from `link.exe` in Git Bash, run `type -a link.exe`. If Git's `/usr/bin/link.exe` comes first, open Developer PowerShell for Visual Studio and return to the same project directory. Check that `where.exe link.exe` lists the MSVC linker first, then retry the install.

Upgrading from 0.5? A config written by 0.5 `init` and a 0.5 baseline stop the run with exit `2` until you migrate them; [UPGRADING.md](UPGRADING.md) has the commands.

## Quick Start

Run the first scan from your project root. Gruff uses its built-in defaults when the project has no configuration.

```bash
./.cargo-tools/bin/gruff-rs summary .

# Explore without failing because of findings.
./.cargo-tools/bin/gruff-rs analyse . --fail-on none

# Gate on warning and error findings.
./.cargo-tools/bin/gruff-rs analyse . --fail-on warning

# Check your unstaged edits. If git fails, the command fails too, instead of passing on an empty patch.
(set -o pipefail; git diff | ./.cargo-tools/bin/gruff-rs analyse --diff - --fail-on warning)

# Check a coding agent's edits. Low-confidence findings are reported but do not fail the check.
# --diff-git-unsafe lets gruff-rs run Git here, so use it only in a repository you trust.
./.cargo-tools/bin/gruff-rs hook --diff-git-unsafe --diff working-tree --fail-on warning --min-confidence medium .

# Emit SARIF for code scanning.
./.cargo-tools/bin/gruff-rs analyse . --format sarif --fail-on none > gruff-rs.sarif

# Generate a fresh-start baseline.
./.cargo-tools/bin/gruff-rs analyse . --generate-baseline
```

## Commands

| Command | Purpose |
| --- | --- |
| `analyse [paths...]` | Run the analyzer and print findings. |
| `summary [paths...]` | Print compact score, pillar, rule, and file summaries. |
| `report [paths...]` | Render an HTML or JSON report to stdout or `--output`. |
| `hook [paths...]` | Emit `gruff.hook.v2` JSON for coding-agent hooks. |
| `check-ignore <paths...>` | Report whether gruff would ignore each path and why, without running analysis. |
| `init` | Write a compact [`.gruff-rs.yaml`](docs/configuration.md) that inherits rule defaults. |
| `migrate-config` | Rewrite a 0.5 config for the current schema, writing the result to a different file. |
| `list` | Print the command table. |
| `list-rules` | Print rule metadata as text or JSON, optionally filtered by selector. |
| `dashboard` | Serve the local browser dashboard. |
| `completion [--shell <shell>]` | Print a shell completion script (`bash` by default). |
| `help` | Print help for gruff-rs or for one command. |

On `analyse` and `report`, `--profile default` keeps the configured rules and score, just like omitting the flag. `--profile security` enables security and sensitive-data rules even when project settings disable them. Only pillars with active rules count toward the grade. On `analyse`, CLI filters then narrow the selection. The command exits with code `2` if they remove every rule or `--include-rule` names a rule outside the profile. If a filtered save would discard unchecked reviews, it exits `2` and preserves the baseline. Use a separate filename for the filtered scan, or pass `--force` to discard those reviews.

## Output Formats

In the JSON analysis report, `paths.extensions.rs.paths.scanned` lists the project-relative paths counted in `paths.analysedFiles`, sorted with each file listed once.

`analyse --format <fmt>` accepts:

| Format | Use it for |
| --- | --- |
| `text` | Human terminal output. |
| `json` | Full `gruff.analysis.v3` report. |
| `sarif` | SARIF 2.1.0 for code scanning. |
| `html` | Self-contained inspection report. |
| `markdown` | Pull-request or issue comment summary. |
| `github` | GitHub Actions workflow annotations. |
| `hotspot` | `gruff.hotspot.v1` file-offender JSON. |

`report --format <fmt>` accepts `html` and `json`.

Both `analyse` and `summary` use the project’s `gruff-baseline.json`. To see reviewed findings, run `gruff-rs summary --no-baseline .`. To use another file, run `gruff-rs summary --baseline reviews.json .`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Run completed and no finding met `--fail-on`. |
| `1` | At least one finding met `--fail-on`. |
| `2` | Fatal diagnostic such as config failure, missing path, parse error, baseline error, diff failure, or invalid input. |

`analyse` defaults to `--fail-on advisory`; `report` and `hook` default to `--fail-on none`. Set per-project defaults for `analyse` and `report` with the `failOn:` block in `.gruff-rs.yaml`; an explicit `--fail-on` always wins.

## CI Usage

Generic CI command:

```bash
./.cargo-tools/bin/gruff-rs analyse . --format github --fail-on warning --no-baseline
```

The composite GitHub Action requires a release with platform archives. Releases before 0.8.0 have none, so install those with `cargo install gruff-rs --locked --version X.Y.Z --root ./.cargo-tools` in your workflow.

<!-- gruff-docs:begin action-version -->

```yaml
jobs:
  gruff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Replace the placeholder with the reviewed commit for v0.9.0.
      - uses: blundergoat/gruff-rs@FULL_40_CHARACTER_COMMIT_SHA # v0.9.0
        with:
          version: 0.9.0
          argv: |
            analyse
            .
            --format
            github
            --fail-on
            warning
            --no-baseline
```

<!-- gruff-docs:end action-version -->

Pin the action to a full 40-character commit SHA and set the matching `version:`. The SHA fixes the action code and `version` picks the binary release. An exact tag such as `v0.8.0` can infer `version`, but tags can move, and `latest` is refused.

`argv` takes one literal argument per non-empty line; spaces stay inside the argument and blank lines are rejected. `working-directory` and `output-file` must resolve inside `GITHUB_WORKSPACE`, even after symlinks are resolved. The installer downloads only from `blundergoat/gruff-rs` GitHub releases and checks the archive against its `.sha256` sidecar, which catches corruption or a mismatched download but cannot prove who published it, because both files come from the same release. The free-form `args` input was removed in 0.5.0; a non-empty value fails with a migration message.

[CI Integration](docs/ci-integration.md) covers SARIF upload, Windows paths, and baselines in CI, and [`action.yml`](action.yml) lists every input.

## Configuration

To share rule thresholds, optionally create `.gruff-rs.yaml` in the project root.

```bash
./.cargo-tools/bin/gruff-rs init
./.cargo-tools/bin/gruff-rs summary .
```

`gruff-rs` reads `.gruff-rs.yaml` from the project root. Use `--config <path>` for another YAML file, or `--no-config` to ignore project config. Every config must declare `schemaVersion: gruff-rs.config.v1`, which `init` writes as the first key. Unknown keys, unknown rule IDs, unknown selectors, and invalid threshold shapes fail closed.

```yaml
schemaVersion: gruff-rs.config.v1

failOn:
  analyse: advisory  # CI gates on advisory+; CLI --fail-on always wins
  # report: none

paths:
  ignore:
    - target/**
    - fixtures/**

allowlists:
  # acceptedAbbreviations controls which short names naming.short-variable permits.
  # This configured list replaces (not merges) built-ins; keep these seeds and
  # append project vocabulary below.
  acceptedAbbreviations:
    - age
    - app
    - db
    - fs
    - id
    - io
    - key
    - log
    - max
    - min
    - now
    - raw
    - rx
    - tx
    - ui
    - url

rules:
  select: []
  ignore: []
  complexity.cognitive:
    threshold: 15
    severity: warning
  security.process-command:
    enabled: true
    severity: error
  sensitive-data.high-entropy-string:
    thresholds:
      minLength: 40
      entropy: 4.5

exclude:
  - rule: security.process-command
    paths: ["tests/**"]
    message_contains: "Command::new"
    reason: "test-only synthetic command"
```

`failOn:` sets the default `--fail-on` for `analyse` and `report`; any other key is refused. The scalar `minimumSeverity:` key never gates: it hides findings below one severity while counts, score, and exit code stay the same. Because a configured `acceptedAbbreviations` list replaces the built-ins, keep the seeds `init` writes and append your own vocabulary.

[Configuration](docs/configuration.md) covers every key, including per-rule thresholds, selectors, exclusions, and sensitive-data exclusions.

## Rules And Pillars

<!-- gruff-docs:begin rule-catalogue -->

The catalogue contains 73 rules:

| Pillar | Rules |
| --- | ---: |
| `complexity` | 3 |
| `dead-code` | 2 |
| `design` | 3 |
| `documentation` | 10 |
| `maintainability` | 7 |
| `modernisation` | 4 |
| `naming` | 3 |
| `security` | 22 |
| `sensitive-data` | 9 |
| `size` | 3 |
| `test-quality` | 7 |

<!-- gruff-docs:end rule-catalogue -->

Use `./.cargo-tools/bin/gruff-rs list-rules --format json --no-config` for the exact built-in rule metadata. See [Rules](docs/rules.md) for rule families, limits, and deferred checks.

<!-- gruff-docs:begin rule-id-examples -->

Generated default config keeps `size.file-length` enabled for Rust source over 1000 substantive lines and marks `waste.unnecessary-clone-candidate` as opt-in, because a clone can be the clearer ownership boundary. `test-quality.long-test` counts from the first assertion onward so fixture setup does not dilute the test-signal check.

<!-- gruff-docs:end rule-id-examples -->

## Custom Rules

Top-level `custom_rules` entries register config-only regex rules under the reserved `custom.<slug>` namespace. They can be selected with exact IDs, `custom.*`, or their public pillar, and they use the normal fingerprint formula.

```yaml
custom_rules:
  - id: custom.no-hack-comment
    pillar: Documentation
    severity: warning
    message: HACK comment marker
    scope: comments
    pattern: '(?m)^[ \t]*//[ \t]*HACK\b'
```

Custom rules are intentionally regex-only; AST patterns, plugins, scripts, external runtimes, and Semgrep-style metavariables are out of scope.

## Baselines And Changed-Code Scans

Baselines suppress reviewed findings by a line-free identity and a reviewed count. The identity hashes the tool language, rule ID, project-relative path, and the finding's subject; neither the fingerprint nor the line number enters it, so adding code above a reviewed finding doesn't bring it back. An occurrence beyond the reviewed count reports as new:

```bash
./.cargo-tools/bin/gruff-rs analyse src --generate-baseline
./.cargo-tools/bin/gruff-rs analyse src --baseline --fail-on warning
./.cargo-tools/bin/gruff-rs analyse src --no-baseline --fail-on none
```

Run `analyse . --generate-baseline` to save `gruff-baseline.json` at the project root. The next scan loads it automatically. In a folder shared with another Gruff tool, use a separate filename for each tool. For example, save with `--generate-baseline gruff-rs-baseline.json` and load with `--baseline gruff-rs-baseline.json`. Both paths start in the directory where you run the command.

The receipt counts accepted occurrences. Sensitive findings and findings whose symbol contains `#` stay visible and count towards the exit status. Only these unsaved findings can trip `--fail-on` during a successful save.

A narrower scan that would drop unchecked reviews exits `2` and leaves the file unchanged. Rerun the original scan or use `--force` if you intend to discard those reviews. Changed-line scans cannot save a baseline, even with `--force`.

A baseline run sorts every finding into **new**, **unchanged** (matched and suppressed from the default list), or **resolved** (a baseline entry no longer found). The counts appear in the scan card and in JSON under `baseline.newFindings`, `unchangedFindings`, and `resolvedFindings`; the findings list shows only new findings. See [Quality Gates](#quality-gates) to fail CI on new findings only.

Changed-code scans keep findings whose location or enclosing declaration overlaps a changed hunk. JSON output counts the findings left out as out of scope in `summary.suppressedFindings`.

For a Git comparison, `analyse --diff-base REF` and `analyse --diff --diff-base REF` select the same base as `analyse --since REF`. All three forms require `--diff-git-unsafe`.

An explicit Git ref such as `--diff HEAD --diff-git-unsafe` selects tracked changes. To include untracked files as well, use `--diff working-tree --diff-git-unsafe` with `analyse` or `hook`, including when you run `hook --fail-on-new`.

```bash
./.cargo-tools/bin/gruff-rs analyse --format json --changed-ranges "3-3,8-10" src/foo.rs
./.cargo-tools/bin/gruff-rs analyse --format json --since HEAD --diff-git-unsafe src/foo.rs
set -o pipefail
git diff | ./.cargo-tools/bin/gruff-rs analyse --format json --diff - src/foo.rs
git diff | ./.cargo-tools/bin/gruff-rs analyse --format json --diff-patch - src/foo.rs
```

Because an empty stdin stream is a valid clean diff, enable `set -o pipefail` (or check `git diff`'s exit status before piping) so a failed producer never looks like a clean run. Use `--changed-scope=hunk` for line/hunk-only filtering; the default is `--changed-scope=symbol`.

When a baseline or diff comparison context is active, `analyse` and `summary` print per-rule deltas after the score and totals header and before the findings list, for example:

```text
Top 5 improved: -1 naming.short-variable
Top 5 regressed: +1 docs.missing-panics-section, +1 docs.missing-param-doc, +1 docs.missing-return-doc, +1 waste.unwrap-expect
```

JSON carries the same data at `extensions.rs.topLevel.perRuleDeltas`, an array of `{ruleId, introduced, removed, net}`. Full-tree scans omit both.

**Coding-agent hook.** `gruff-rs hook` lets an agent see findings on the code it just changed instead of unrelated debt in the same file. It emits `gruff.hook.v2` JSON: `--changed-ranges` keeps findings on the changed lines and the functions that contain them, `--diff -` reads a unified patch from stdin without running Git, `--diff <REF> --diff-git-unsafe` drops findings the base revision already had, `--baseline` hides reviewed debt, `--fail-on-new` fails on findings the baseline doesn't cover, and `hook --capabilities` reports the contract version and supported flags before a run. goat-flow ships a PostToolUse hook (`gruff-code-quality.mjs` since goat-flow 1.19.0) that calls `gruff-rs hook` once `hook --capabilities` reports `gruff.hook.v2`; its `gruff-code-quality.md` playbook covers setup and triage.

Config `paths.ignore` applies in every mode, including explicit file arguments and every diff mode, so a hook can pass any changed file and get no findings for an ignored one; `--include-ignored` opts into Git and built-in default ignores only and never overrides `paths.ignore`. Ignored paths are listed under `paths.details` with their `source` and `pattern`, and `check-ignore` answers the same question per path without analysing. See [CI Integration](docs/ci-integration.md).

## Quality Gates

Beyond the binary `--fail-on <severity>`, a `gate:` block in `.gruff-rs.yaml` gates on finding **counts** — per severity and/or a total cap:

```yaml
gate:
  total: 200            # optional: fail when total findings exceed this
  severity:
    error: 0            # optional per-severity caps (omitted = unlimited)
    warning: 10
  onMatch: fail         # `fail` (default, exit 1) | `warn` (diagnostic only)
  scope: new            # optional: `new` (needs a baseline) | `all` (default: scope unset)
```

Every gated run records a `gate` diagnostic with the per-severity breakdown and its `pass`, `trip`, or `warn` decision, rendered in text, JSON, and SARIF. When both the `gate:` block and `--fail-on` are set, the gate evaluates first, and a trip with `onMatch: fail` exits `1`. A malformed gate (unknown key, negative count, bad `onMatch` or `scope`) is a config error (exit `2`) naming the offending path.

**Fail only on new findings.** `--fail-on-new` fails the run on findings introduced since the baseline, while the gate diagnostic still shows baselined debt (`… (baseline: N new, M unchanged)`). It is shorthand for `gate.scope: new` with a default `error: 0` cap:

```bash
./.cargo-tools/bin/gruff-rs analyse src --baseline --fail-on-new
```

`--fail-on-new` needs a baseline; without one the run is a config error (exit `2`), because "new" means nothing without something to compare against. `scope: all` counts every finding, new and baselined. With `scope` unset, the gate counts the findings the run reports, which are only the new ones when a baseline is applied. Resolved findings (`baseline.resolvedFindings`) never count toward any gate.

## Dashboard

```bash
./.cargo-tools/bin/gruff-rs dashboard --host 127.0.0.1 --port 8766 --project-root .
```

The dashboard renders HTML reports on demand. It has no authentication, so keep the default loopback bind unless the network is trusted. The other gruff ports use different default ports (see [Dashboard](docs/dashboard.md)); pass `--port` to run several dashboards at once.

## Trust Boundary

Default scans are source-only and local-only. `gruff-rs` does not execute target code, run Cargo build scripts, call Git unless a Git-backed changed-region mode is explicitly requested, query registries, read vulnerability feeds, or run benchmarks. Dependency checks read `Cargo.toml` and `Cargo.lock` as data. Candidate wording means the analyzer found a deterministic static signal, not type-aware or runtime certainty.

## Stability Contract

<!-- gruff-docs:begin release-line -->

`0.9.x` is the active release line. Rule IDs, finding fingerprints, baseline identity, JSON schema version `gruff.analysis.v3`, SARIF rendering, and CLI exit semantics are the contract for that published line. Larger contract changes move to a later release line. See [UPGRADING.md](UPGRADING.md) for earlier release contracts.

<!-- gruff-docs:end release-line -->

## How It Compares

| Tool | Relationship |
| --- | --- |
| Clippy | Canonical Rust lint pass. `gruff-rs` adds deterministic reports, baselines, scoring, project-level rules, and SARIF. Run both. |
| `cargo audit` / `cargo deny` | Vulnerability and dependency policy tools. `gruff-rs` does not query advisory feeds. |
| rustfmt | Formatting only. `gruff-rs` does not format code. |
| rust-analyzer | IDE language server. `gruff-rs` is a CI/CLI gate with stable fingerprints and reports. |
| Tests and review | Still required; gruff findings are static review prompts, not runtime proof. |

## Development

```bash
bash scripts/preflight-checks.sh
cargo test
cargo clippy --all-targets -- -D warnings
bin/gruff-rs analyse . --format json --no-baseline
```

`scripts/preflight-checks.sh` is the full gate CI runs. Its checks include shell lint and hook self-tests, dependency audit, workflow validation, formatting, Clippy, tests, fixture and smoke scans, documentation drift checks, and a dogfood scan of this repository gated by `failOn.analyse` in `.gruff-rs.yaml`.

## Documentation

- [Documentation index](docs/README.md) - starting point for the guides below.
- [Mission](docs/mission.md) - what gruff governs and why.
- [Configuration](docs/configuration.md) - config discovery, selectors, exclusions, and custom rules.
- [Rules](docs/rules.md) - rule IDs, severities, thresholds, and remediation guidance.
- [Output Formats](docs/output-formats.md) - text, JSON, HTML, Markdown, GitHub annotations, hotspot, and SARIF.
- [CI Integration](docs/ci-integration.md) - GitHub Actions, SARIF upload, baselines, and patch diff scans.
- [Dashboard](docs/dashboard.md) - local dashboard flags and safety model.
- [Releasing](docs/releasing.md) - maintainer steps from a verified commit to a published release.
- [Changelog](CHANGELOG.md)
- [Upgrading](UPGRADING.md)
- [Action metadata](action.yml)
- [Fixture notes](fixtures/README.md)
- [Test fixture notes](tests/fixtures/README.md)

## Author

Built by [Matthew Hansen](https://www.blundergoat.com/about).

## License

Licensed under either of:

- [MIT](LICENSE-MIT)
- [Apache-2.0](LICENSE-APACHE)
