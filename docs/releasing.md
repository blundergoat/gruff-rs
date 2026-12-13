# Releasing

This is the maintainer's path from a verified commit to a published gruff-rs release. Publication is always a
human step: nothing here tags, pushes, or uploads on its own.

## Bump The Version

```bash
bash scripts/bump-version.sh --version X.Y.Z
```

The script sets the crate version in `Cargo.toml`, the source of truth, and refreshes `Cargo.lock`. It never runs
git. Then, by hand:

- Rename the `## Unreleased` heading in `CHANGELOG.md` to `## vX.Y.Z - YYYY-MM-DD` (the dated heading format `preflight-checks.sh --release-check` requires).
- Move the README's machine-checked release blocks to the new version: the published package line, the
  `cargo install --version` example, the action pin comment and `version:` input, and the active release line.
  The preflight's documentation drift guard names every stale value in one run.

## Required Release Gates

```bash
bash scripts/preflight-checks.sh
bash scripts/preflight-checks.sh --release-check
```

The first run is the full project gate CI runs. `--release-check` also requires the crate version to be newer than
the latest local `vX.Y.Z` tag and present in `CHANGELOG.md`.

## Package Review

```bash
cargo package --locked --list
bash scripts/publish-crates.sh
```

`publish-crates.sh` verifies the crate package and runs `cargo publish --dry-run --locked`. It uploads only with
`--publish`, after a confirmation. When `CARGO_REGISTRY_TOKEN` is set, it checks that token before preflight and explains how to replace a rejected token. Cargo authenticates with its configured credential provider at upload.

## Publish And Verify

1. Dispatch the `Release` workflow on the release commit before tagging. It proves the source, the Cargo package and
   all five platform archives at that one commit, using the rows `scripts/release-targets.sh` prints, and stops
   there.
2. Push the exact `vX.Y.Z` tag. The same workflow then publishes the verified crate. It creates an unpublished
   GitHub draft, uploads the verified archives, checks with `scripts/release-contract.sh verify-draft` that the
   draft holds exactly the verified asset set, and only then publishes it.
3. Replace the release notes. The workflow publishes the release with GitHub's generated notes (`--generate-notes`),
   so swap in the curated notes with `gh release edit vX.Y.Z --notes-file <notes.md>`.
4. Confirm the published version with `cargo install gruff-rs --locked --version X.Y.Z` in a clean directory.

## Verify the published archive before documenting the prebuilt install

Use a fresh Rust project with a `src/main.rs`, a README and no Gruff config or baseline. With `cargo-binstall` installed, replace `X.Y.Z` with the published version and run these commands from the project root.

```bash
cargo binstall gruff-rs@X.Y.Z --strategies crate-meta-data --root ./.cargo-tools
./.cargo-tools/bin/gruff-rs summary .
./.cargo-tools/bin/gruff-rs --version
```

The `crate-meta-data` strategy uses the archive URL declared by the published crate. Check that the installer reports the matching `blundergoat/gruff-rs` release archive and that the installed binary prints the requested version. Restore the prebuilt Install example in the README only after the first summary exits 0, scans the sample, and leaves the project without a Gruff config or baseline.
