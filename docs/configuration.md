# Configuration

gruff-rs reads YAML configuration and applies it before rule analysis.

## Starting a project

Run `gruff-rs init` to create `.gruff-rs.yaml`. The starter lists ignored paths and the 16 accepted abbreviations. Rules inherit the installed defaults. Uncomment the `size.file-length` example to set a limit and severity together.

For an existing project, [review the upgrade instructions](../UPGRADING.md#refresh-your-config-after-upgrading) before running `init --force`. It keeps local ignores and settings that differ from current defaults, then lists each redundant setting it removed.

## Discovery

Default discovery checks the project root for `.gruff-rs.yaml`.

Use `--config <path>` to load a specific YAML file, or `--no-config` to run
with built-in defaults. Explicit `.json` config paths are rejected; use YAML.

## Root Keys

Every config must declare `schemaVersion: gruff-rs.config.v1` (`init` writes it
as the first key). `init --force` can add a missing version to an otherwise valid file. The supported top-level sections are:

- `schemaVersion` (required) — config schema version; must be `gruff-rs.config.v1`.
- `paths`
- `allowlists`
- `rules`
- `custom_rules`
- `exclude`
- `sensitiveExclusions` — the only setting that suppresses a sensitive-data finding.
- `failOn` — per-subcommand `--fail-on` defaults for `analyse` and `report`.
- `minimumSeverity` — one severity; the display floor for reported findings.
- `deepScanBudget` — paired line and byte bounds for deep Rust-source analysis.
- `gate` — count-based quality gate (per-severity and total caps).

Unknown sections are rejected so config mistakes fail early.

## Deep Scan Budget

Deep Rust analysis is bounded by default after `.rs` source classification:

```yaml
deepScanBudget:
  enabled: true
  maxLines: 20000
  maxBytes: 2000000
```

Crossing either limit degrades that Rust file instead of excluding it. The file
still counts as analysed, and text-level size and sensitive-data checks still
run; `size.file-length` counts only its code lines, leaving out blank, comment,
doc-comment and attribute lines. Block parsing, AST walking, Rust-code and comment custom rules, and
other deep analysis do not. Non-code text such as `.env`, JSON, YAML, TOML,
and `.conf` never enters this budget and remains fully scanned.

Each degradation emits a non-fatal `bounded-deep-scan` diagnostic naming the
path, observed line and byte counts, both effective limits, and whether they came
from `default`, `config`, or `cli`. The diagnostic is visible in text, JSON,
SARIF, HTML, Markdown, GitHub annotations, hotspot JSON, summary, dashboard, and
hook outputs.

All three keys are optional, but supplied limits must be positive integers and
unknown keys are rejected. Pass `--deep-scan-budget LINES:BYTES` to `analyse`,
`report`, `summary`, `dashboard`, or `hook` to override both limits atomically;
pass `--deep-scan-budget off` to disable the budget. The CLI value takes
precedence over project config.

## Paths

Use `paths.ignore` for project-specific ignore patterns:

```yaml
paths:
  ignore:
    - target/
```

Directories named `vendor`, `vendors`, `third_party`, `third-party`,
`bower_components` or `dist`, at any depth and in any letter case, and files with
`.min.` directly before the final extension, such as `settings.min.json`, are
skipped by default even when a `.gitignore` exists, and reported in
`paths.details` with the reason `dependency`, `build-output` or `generated`.
`--include-ignored` or an explicit file argument scans them.

## Allowlists

`allowlists` accepts `acceptedAbbreviations`, a string array:

```yaml
allowlists:
  acceptedAbbreviations:
    - db
    - fs
```

`acceptedAbbreviations` sets which short names `naming.short-variable` permits.
The configured list replaces the built-in list rather than merging with it, and
entries are lowercased at load time, so keep the seeds you still want and append
project vocabulary below them.

The 0.5 key `secretPreviews` is removed. Every sensitive-data marker is now
unconditional and carries none of the matched characters, so the key no longer
did anything. A configuration carrying it, even as an empty list, is refused
with that explanation; `gruff-rs migrate-config` deletes it. See
[Rules](rules.md) for the marker grammar.

## Rule Selection

`rules.select` narrows the run to the rules it matches, default-off rules
included, and `rules.ignore` drops rules from it:

```yaml
rules:
  select:
    - security.process-command
  ignore:
    - sensitive-data.aws-access-key
```

A selector is an exact rule ID, a dotted prefix such as `security.*`, or a
public pillar such as `Security`.

## Per-Rule Settings

Each `rules.<id>` entry can set `enabled`, `severity`, `excludeFromScore`
(findings stay visible but stop affecting the score), and rule `options` such
as `everyCallable`. A thresholded rule takes one `threshold` paired with its
`severity`.

The default `docs.missing-return-doc.options.everyCallable: true` checks documented callables with unit or diverging returns, as well as value returns. Set it to `false` to check only public value-returning functions and skip `Result` returns.

A detector with independent knobs takes a `thresholds` map of named parameters
instead, and only `sensitive-data.high-entropy-string` has one: `minLength`, a
whole number from 1 to 65535 (default 32), and `entropy`, a number of zero or
more in bits per character (default 4.2). Each value is checked when the config
loads, and a `thresholds` map on any other rule is refused. `list-rules --format
json` names every rule's bar under `thresholds` (for example
`{"maxComplexity": 15}`); that listing describes the bar, so set a single-bar
rule through its `threshold` key, not by copying the map.

## Custom Rules

`custom_rules` can add deterministic regex-backed checks:

```yaml
custom_rules:
  - id: custom.todo-marker
    pillar: Documentation
    severity: advisory
    message: TODO marker
    scope: text
    pattern: TODO
```

`scope` is `text`, `rust-code`, or `comments`.

## Exclusions

Use `exclude` for documented suppressions:

```yaml
exclude:
  - rule: waste.unwrap-expect
    paths: ["examples/**"]
    message_contains: "unwrap()"
    reason: example programs stop at the first error
```

Each entry takes a `rule` (an ID or selector) and a required `reason`; optional
`paths` globs and `message_contains` text narrow it.

`exclude` covers every pillar except sensitive data; a sensitive-data finding is
suppressed only by `sensitiveExclusions` below.

## Sensitive Exclusions

`sensitiveExclusions` is the only setting that suppresses a `sensitive-data.*` finding. It
is a separate section from `exclude` so that no suppression can ever be expressed
in terms of a matched secret: the section accepts no message or value key at all.

Two built-in skips also hide sensitive-data findings, and count each one in
`suppressions`: the entropy rule in package-manager lockfiles, and every
sensitive-data rule except `sensitive-data.pii-test-fixture` in test, fixture
and example files. A configured entry applies before either, so a finding it
claims is counted under the entry.

```yaml
sensitiveExclusions:
  - rule: sensitive-data.aws-access-key   # exactly one rule id, sensitive-data pillar only
    path: tests/fixtures/aws-sample.env   # exactly one project-relative path
    symbol: Fixtures::awsSample           # optional; narrows the scope further
    reason: Synthetic key used by the loader fixture; not a live credential.
```

An entry suppresses a finding only when the rule id matches exactly, the finding's
project-relative path matches exactly, and — when `symbol` is present — the
finding's symbol matches exactly. Nothing else is suppressed: the same rule in
another file, and another rule in the same file, both keep reporting. No
sensitive-data rule stamps a symbol today, so an entry carrying `symbol`
legitimately matches nothing; that is expected, not a defect.

Entries are written by hand. gruff-rs never converts a reported marker, preview,
or finding into one, because a suppression is a review decision that needs a
rationale a person can read.

These entries are rejected before analysis starts, each with an error naming the
entry index and the offending key (exit code 2):

- `rule` missing, empty, a wildcard or glob (`*`, `sensitive-data.*`), a pillar
  selector (`sensitive-data`), an unknown rule id, or a known rule outside the
  sensitive-data pillar.
- `path` missing, empty, absolute, containing a `..` component, or containing a
  glob metacharacter.
- Any key outside `rule`, `path`, `symbol`, and `reason` — including
  `message_contains`, `value`, and `preview`.
- `reason` missing, empty, or whitespace-only.
- A second entry claiming the same rule, path, and symbol as an earlier entry,
  because two entries over one scope would split the audit count arbitrarily.

An entry that matches no finding is not an error. It reports `suppressed: 0`, so
fixing the underlying problem never breaks a build.

Every entry publishes one row in the report's `suppressions` array
(`{index, rule, paths, reason, suppressed}` plus `symbol` when present) and contributes to the
`Suppressed findings: N via …` line on the `analyse` and `summary` text output,
where its row is labelled `sensitiveExclusions[<index>]`. Both commands apply the
exclusion, so both publish the count; `summary --format json` carries the same
`suppressions` array, because the `gruff.summary.v3` envelope is the analysis
envelope with only `findings` removed. Suppressed findings are excluded from scoring and
exit codes but are never silently invisible, and no reported field carries matched
value material.

## Inline Suppressions

An `allow` or `expect` attribute naming a lint that makes a gruff-rs rule's claim
also suppresses that finding where it was written: `clippy::too_many_lines` for
`size.function-length`, `clippy::too_many_arguments` for `size.parameter-count`,
`clippy::cognitive_complexity` for `complexity.cognitive`, `dead_code` or `unused`
for `dead-code.unused-private-function` and
`dead-code.unused-private-item-candidate`, and `clippy::disallowed_names` for
`naming.placeholder-identifier`. The attribute counts on the item, on an impl,
trait or inline module enclosing it, or as the file's own `#![allow(...)]`; an
attribute inherited from another file, such as a crate root's `#![allow]`, is not
read yet. A clippy group such as `clippy::pedantic` is not one of these lints. In a
workflow file, zizmor's `# zizmor: ignore[unpinned-uses]` or
`ignore[dangerous-triggers]` on the reported line or alone above it suppresses the
matching workflow finding. Each suppression adds one row per file and rule after
the built-in rows, numbered on from them, with `source: "inline"`, the reason
"Another tool's suppression comment names this check, so the finding is suppressed
where it was written." and the text label `inline[<path>]`; SARIF keeps the finding
as a result with an `inSource` suppression.

## Exit Gate Defaults

`failOn` sets the default `--fail-on` threshold per subcommand so CI
invocations can omit the flag:

```yaml
failOn:
  analyse: advisory
  report: none
```

Only `analyse` and `report` are accepted, because they are the two commands whose
exit code gates; any other key is a config error that names the valid ones.
Values are `none`, `advisory`, `warning`, or `error`, where `none` turns gating
off. An explicit `--fail-on` on the command line always wins.

Across the Gruff family only `analyse` and `report` are accepted by every port, so a
polyglot repository that shares one `failOn` block should write only those two keys.
`summary` is accepted by gruff-go and gruff-ts, and `dashboard` by gruff-go, gruff-php
and gruff-py; each other port, gruff-rs included, refuses the key with exit 2 rather
than ignoring it, because it ships no gate for that command.

`minimumSeverity` is a different key and never gates. It takes one severity —
`advisory`, `warning`, or `error` — and is the display floor, hiding findings
below it from the reported list while the counts, the score, and the exit code
stay unchanged. The 0.5 per-command `minimumSeverity:` map is refused with an
error naming `failOn` and a `gruff-rs migrate-config` hint; `gruff-rs migrate-config`
performs the rename, removes empty `minimumSeverity:` placeholders, deletes
`allowlists.secretPreviews`, and strips the fifteen retired 0.5 rule IDs.

## Quality Gate

`gate` fails a run on finding counts rather than on a single severity threshold:

```yaml
gate:
  total: 200
  severity:
    error: 0
    warning: 10
  onMatch: fail
  scope: new
```

`total` and each `severity` entry are optional caps, and an omitted severity is
unlimited. `onMatch` is `fail` (exit `1`) or `warn` (diagnostic only). `scope`
selects which findings count: `new` counts only findings introduced since the
baseline, `all` counts every finding, and with `scope` unset the gate counts the
findings the run reports, which are only the new ones when a baseline is
applied. `--fail-on-new` is the CLI alias for `scope: new`; both require a
baseline, and without one the run fails with exit `2`. A malformed gate is a
config error (exit `2`) naming the offending path.

## Compatibility

gruff-rs loads YAML only and keeps its own `custom_rules` and `exclude`
sections. `sensitiveExclusions` is shared across the gruff ports: its shape,
rejections, and audit row are identical in every port.
