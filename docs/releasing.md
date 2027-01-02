# Releasing

This is the maintainer's path from a verified commit to a published gruff-rs release. The `Release` workflow publishes
nothing until you push the release tag.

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

1. Push the exact `vX.Y.Z` tag. You can publish the GitHub release with your notes at the same time. Leave it without
   files, because the workflow adds them.
2. Wait for the `Release` workflow. It proves the source, the Cargo package and the five platform archives that
   `scripts/release-targets.sh` lists. Two separate jobs then publish them:
   - **Release files.** The workflow adds the verified archives to your release and keeps your notes. If there is no
     release yet, it creates a draft with generated notes and publishes it once every file is there. It stops if the
     release is a draft or already has files.
   - **Crate.** The workflow publishes the crate with the `CARGO_REGISTRY_TOKEN` repository secret. It skips this if
     crates.io already has the version. If this job fails, the release files are still added.
3. If the workflow created the release, replace its generated notes with
   `gh release edit vX.Y.Z --notes-file <notes.md>`.
4. Confirm the published version with `cargo install gruff-rs --locked --version X.Y.Z` in a clean directory.

To test a release without publishing it, run the `Release` workflow by hand on the release commit. It stops after the
archives are verified.

## Verify the published archive before documenting the prebuilt install

Use a fresh Rust project with a `src/main.rs`, a README and no Gruff config or baseline. With `cargo-binstall` installed, replace `X.Y.Z` with the published version and run these commands from the project root.

```bash
cargo binstall gruff-rs@X.Y.Z --strategies crate-meta-data --root ./.cargo-tools
./.cargo-tools/bin/gruff-rs summary .
./.cargo-tools/bin/gruff-rs --version
```

The `crate-meta-data` strategy uses the archive URL declared by the published crate. Check that the installer reports the matching `blundergoat/gruff-rs` release archive and that the installed binary prints the requested version. Restore the prebuilt Install example in the README only after the first summary exits 0, scans the sample, and leaves the project without a Gruff config or baseline.
