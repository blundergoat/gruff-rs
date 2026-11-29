# gruff-rs docs

These guides expand on the top-level [README](../README.md).

## Core Docs

- [Mission](mission.md) - what gruff governs and why: agent-code governance for reviewer verifiability, security, and genuine tests.
- [Configuration](configuration.md) - config discovery, selectors, exclusions, and custom rules.
- [Rules](rules.md) - rule IDs, severities, thresholds, and remediation guidance.
- [Output Formats](output-formats.md) - text, JSON, HTML, Markdown, GitHub annotations, hotspot, and SARIF.
- [CI Integration](ci-integration.md) - GitHub Actions, SARIF upload, baselines, and patch diff scans.
- [Dashboard](dashboard.md) - local dashboard flags and safety model.

## Maintainer Docs

- [Releasing](releasing.md) - the path from a verified commit to a published release.
- [Git Commit Standard](https://github.com/blundergoat/gruff-rs/blob/main/docs/coding-standards/git-commit-message.md) - commit message rules. It is linked absolutely because `Cargo.toml` leaves `docs/coding-standards/` out of the published crate.

## Shared Contract

gruff-rs is one of five gruff ports (Go, PHP, Python, Rust, and TypeScript) that share their JSON, baseline, hook, and scoring contracts. The shared rules live in a workspace document that ships in no crate, so these docs describe the behaviour directly. Rust keeps three documented extensions: patch-based diffing, the explicit opt-in for Git-backed diffs, and `init --stdout`.
