# CI Integration

gruff-rs is designed to run as a deterministic CI quality gate.

## GitHub Actions

The action downloads a platform archive. Releases before 0.8.0 have no published archives, so use the [Cargo install](../README.md#install) in CI for those.

```yaml
name: gruff-rs

on: [push, pull_request]

jobs:
  analyse:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # needed by upload-sarif
    steps:
      - uses: actions/checkout@v7
      # Replace the placeholder with the reviewed commit for v0.9.0.
      - uses: blundergoat/gruff-rs@FULL_40_CHARACTER_COMMIT_SHA # v0.9.0
        with:
          version: 0.9.0
          argv: |
            analyse
            src
            --format
            sarif
            --fail-on
            none
          output-file: gruff-rs.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: gruff-rs.sarif
```

Replace `FULL_40_CHARACTER_COMMIT_SHA` with the reviewed full commit SHA for
v0.9.0 and keep `version: 0.9.0` in step with it. The SHA pins the action code;
`version` picks the binary, and a full-SHA caller must always supply it. An
exact action tag can infer its matching version, but tags can move. `latest`,
and an omitted version on a ref that is not a release tag, fail closed.

`argv` takes one literal argument per non-empty line and never treats spaces or
shell metacharacters inside a line as syntax. Relative `working-directory` and
`output-file` paths are rooted in the workspace, and lexical or symlink escapes
fail before the analyzer runs. Windows runners may give either path natively,
as a drive root such as `D:\a\repo\repo\crate` or a UNC share: the action
converts it and `GITHUB_WORKSPACE` to one notation before comparing, so a path
outside the workspace still fails. A drive-relative value such as `C:crate`
names no root, so it is rejected rather than guessed.

The installer downloads the exact platform archive and its `.sha256` sidecar
from `blundergoat/gruff-rs` GitHub releases only, checks the checksum and the
archive members, and installs only the binary into a private `RUNNER_TEMP`
directory.
The checksum catches corruption or a mismatched asset, but it cannot prove who
published the release, because both files come from the same place. Each error
names its stage: install, checksum/archive, or analyzer execution.

The free-form `args` input was removed in v0.5.0. Any non-empty value fails
with exactly:

```text
gruff-rs action: input 'args' is no longer supported; use 'argv' with one literal argument per non-empty line, for example:
argv: |
  analyse
  .
  --format
  sarif
```

## Quality Gate

For blocking jobs, choose the lowest severity that should fail the build:

```sh
./.cargo-tools/bin/gruff-rs analyse src --fail-on warning
```

Use `--fail-on none` when the job should only publish reports.

## Baselines

Generate an adoption baseline after reviewing current findings:

```sh
./.cargo-tools/bin/gruff-rs analyse src --generate-baseline
```

Refresh the baseline with the same paths and settings used to create it. A file filter, a rule selection, a different config or a deep scan limit can leave old reviews unchecked. If a refresh would lose any of them, it exits `2` without changing the file. Use `--force` only after reviewing what will be discarded. Keep changed-line checks separate from baseline generation. A v3 baseline from `0.8.0` still loads, but [save its replacement to a separate file](../UPGRADING.md#upgrade-a-rust-v3-baseline).

A successful save exits `0` when it accepts every finding. Check the receipt for sensitive findings and symbols containing `#`. They remain subject to the gate. Use `--baseline gruff-rs-baseline.json` to load a file saved with `--generate-baseline gruff-rs-baseline.json` when several Gruff tools share a folder.

`analyse` and `summary` both load `gruff-baseline.json` at the project root. Use `gruff-rs summary --no-baseline .` to include reviewed findings or `gruff-rs summary --baseline reviews.json .` to select a file. An old baseline or one from another tool causes exit `2`. Treat a partial scan as incomplete even if the grade is high.

## Diff Scans

Rust keeps a safety-biased diff contract:

```bash
set -o pipefail
git diff | ./.cargo-tools/bin/gruff-rs analyse src --diff - --format json --fail-on none
git diff | ./.cargo-tools/bin/gruff-rs hook src --diff - --format json --fail-on-diagnostics
./.cargo-tools/bin/gruff-rs analyse src --diff-patch /tmp/gruff.patch --format json --fail-on none
./.cargo-tools/bin/gruff-rs analyse src --diff staged --diff-git-unsafe --fail-on warning
```

Literal `--diff -` reads a unified patch from standard input without executing Git on both `analyse` and `hook`, so it does not require `--diff-git-unsafe`; `--diff-patch` remains an `analyse` alias for patch files or stdin. Because empty stdin is accepted as a valid no-change diff, guard pipelines with `set -o pipefail` (or capture and verify the producer's exit status first) so a failed `git diff` cannot mask itself as a clean scan. `--diff-git-unsafe` stays required for every Git-executing `--diff` mode (`working-tree`, `staged`, `unstaged`, or a Git ref), `--since` and `--diff-base`.

While merge conflicts remain, `--diff unstaged` checks each conflicted file in
full. `--diff staged` exits with code 2 and names the files, because Git has no
single staged version of them. Both apply to `analyse` and `hook`.

With `hook --diff -`, whole-file findings such as `size.file-length` appear for
files that the patch adds, renames or copies. They stay hidden for files that it
only edits, because a patch cannot show whether such a finding is new.

## Report size crossings

Check `hook --capabilities` for `supports.sizeBandCrossings` and use the
option in `flags.sizeBandCrossings`. Existing commands keep their behaviour.
Only use `--diff-git-unsafe` in a repository you trust.

```bash
./.cargo-tools/bin/gruff-rs hook --diff-git-unsafe --report-size-crossings --diff working-tree --fail-on warning --min-confidence medium .
```

This compares the working tree with `HEAD`. Use `--diff <ref>` to select a
single commit. The hook reports an already oversized function once when
its length moves from below 1.5 times the `size.function-length` limit
to that boundary or above. Both measurements must use the same limit
and match the same declaration in the changed scope. Functions that share a
name in one file are matched in order, but only if both versions have the same
number of them. Otherwise the hook reports no crossing for that name.
Growth within a band adds no finding. First violations follow the usual rules.

Use this option without `--baseline` or `--fail-on-new`. Staged, unstaged,
stdin, range and mixed selectors are unsupported. An invalid request or
unusable Git base exits with code 2. A crossing keeps its severity and
confidence. It exits with code 0 by default or 1 when the gate blocks it.

## Ignore Scope (Coding-Agent Hook)

Config `paths.ignore` in `.gruff-rs.yaml` is **authoritative in every invocation
mode** — directory walk, explicit file arguments, and every diff mode. A path
matching `paths.ignore` produces no findings however it was supplied, so a
coding-agent hook can pass the agent's changed files directly without surfacing
out-of-scope findings. `--include-ignored` opts into git-ignored and built-in
default paths only; it never reveals a config-ignored path, and VCS
internals stay blocked.

Each ignored path is listed under `paths.details`, beside the plain
`paths.ignoredPaths` string list:

```jsonc
"details": [
  { "path": "vendor/lib.rs", "reason": "config-ignore", "source": "config", "pattern": "vendor/**" }
]
```

`source` is one of `config`, `gitignore`, or `default`.

## check-ignore

`check-ignore` answers, per path, whether gruff would ignore it and why — using
the same config and ignore engine as `analyse`, with no analysis. A hook can call
it to scope its own work:

```sh
./.cargo-tools/bin/gruff-rs check-ignore --format json src/app.css vendor/lib.rs src/main.rs
# [{ "path": "src/app.css", "ignored": false, "source": null, "pattern": null },
#  { "path": "vendor/lib.rs", "ignored": true, "source": "config", "pattern": "vendor/**" },
#  { "path": "src/main.rs", "ignored": false, "source": null, "pattern": null }]
```

The array carries one entry per input path, in the order given, so a caller can
pair results with its own path list by index. Because `check-ignore` applies the
same explicit-file policy as `analyse <file>`, config `paths.ignore` and VCS
internals always ignore matching paths, while explicit supported files bypass
`.gitignore` and built-in directory defaults.

Exit codes mirror `git check-ignore`: `0` when at least one path is ignored, `1`
when none are, `2` on error. Text output lists the ignored paths; add `-v` to
append `\t<source>:<pattern>`.

## Workflow And Action Files

Root `.github/workflows/*.yml` and `*.yaml` files are read as workflows. A file
named exactly `action.yml` or `action.yaml` is read as composite-action metadata
only when you pass it explicitly, and then gets the step rules that understand
both syntaxes:
remote downloads piped into a shell, and third-party `uses:` dependencies
without full commit SHAs. Workflow permissions, `pull_request_target`, and
pull-request secret checks stay workflow-only, because action metadata has no
trigger or permission contract.

Because config `paths.ignore` binds explicit paths too, a project that ignores
`.github/**` can still audit those files by passing them with
`--no-config --no-baseline` and one `--include-rule` per GitHub rule. This repository's preflight does that
for its own workflows and `action.yml`.
