---
category: report
last_reviewed: 2026-12-25
---

## Footgun: Internal Path Counts Include Unread Files

**Status:** active | **Created:** 2026-12-04 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** Verify unread-file totals against the serialized report when changing a read diagnostic.
**Trigger phase:** VERIFY

The M28 certificate test initially compared `PathSummary.analysed_files` with the number of readable files. The internal field held four discovered files. The JSON report counted one readable Rust file and showed four under `summary.discoveredFiles`. The analysed-file count subtracts both `read-error` and `read-skip-non-utf8` diagnostics in `src/machine_contract.rs` (search: "fn analysed_file_count"). The test checks both JSON counts in `src/tests/scenarios/discovery.rs` (search: "fn directory_scans_report_binary_certificate_files_and_continue").

## Footgun: A Rule That Reads New Declarations Moves Saved Approvals

**Status:** active | **Created:** 2026-12-25 | **Evidence:** ACTUAL_MEASURED
**Decision changed:** When a rule starts to report on a kind of declaration it skipped before, give those findings a symbol of their own, and compare with a baseline that the released version wrote.
**Trigger phase:** ACT
**Caught at:** VERIFY

A baseline row names its finding by rule, file, symbol and a number among equal symbols. `src/baseline_identity.rs` (search: `fn finding_identities_with_inventory`) gives out that number in source order. A new finding under an old name therefore takes the number of another function.

On 2026-12-25 the documentation rules began to read trait methods under their bare names. Against baselines that 0.8.0 had written for 11 projects, 436 of 32,172 accepted findings came back as new, and 165 findings that nobody had accepted stayed hidden. Every rule test passed, because none of them used a baseline.

These methods are now called `Store::get`, in `src/built_in_rules/comment_item_and_blocks.rs` (search: `fn rust_trait_method_blocks`). `src/built_in_rules/mod.rs` (search: `if retain_function_blocks {`) also adds them to the function list, so a changed line inside a method still finds the findings at its head.

Regression coverage: `src/tests/scenarios/baseline.rs` (search: `fn a_trait_method_does_not_inherit_the_review_of_a_function_with_its_name`) and `src/tests/scenarios/diff/changed_ranges.rs` (search: `fn changed_ranges_symbol_scope_covers_the_methods_of_a_trait`).

## Footgun: Per-Format Renderer Helpers Tend To Duplicate

**Status:** active | **Created:** 2026-05-25 | **Evidence:** OBSERVED

`src/report.rs` (search: `pub(crate) fn pillar_label`) maps `Pillar` variants to canonical kebab-case strings used in JSON, HTML, Markdown, and text output. Before 0.1.2 this helper was duplicated as private `fn pillar_label` in `src/summary.rs`, `src/render/markdown.rs`, and `pub(crate) fn pillar_label` in `src/html_report/mod.rs` — three byte-identical 14-line match arms. PR #3 added the third copy as part of new format coverage; the duplication was invisible because each module compiled in isolation.

The trap is structural: each renderer module owns its own formatting, so the natural copy-paste move when adding a new format produces another duplicate. Adding a new `Pillar` variant then requires updating each copy by hand; drift is silent because a missed renderer keeps compiling (just falls through to a default-arm string).

The helper in `src/html_report/mod.rs` (search: `pub(crate) fn severity_text`) is the next likely victim — currently only one consumer, but the same shape. Promote it to `src/report.rs` before a second renderer needs it.

**How to apply:**

- Helpers that map an enum variant defined in `src/report.rs` to a display string live in `src/report.rs` next to the enum, marked `pub(crate)`, imported by every consumer.
- Re-export at crate root via `use report::{... new_helper};` in `src/main.rs` so submodules can write `crate::new_helper`.
- When reviewing a new renderer module or `goat-review`-ing a diff, grep for `fn .*pillar.*Pillar.*->` / `fn .*severity.*Severity.*->` / `fn .*confidence.*Confidence.*->` shapes — they signal a duplication opportunity.

Pattern for the canonical-helper-next-to-enum approach: [[architecture]] in patterns/.

## Footgun: AnalysisReport Tree Silently Reshapes gruff.analysis.v2 JSON

**Status:** active | **Created:** 2026-05-25 | **Evidence:** OBSERVED

The title records the historical v2 surface. At that time derived serialization of `AnalysisReport` and nested types made internal struct additions visible in JSON. Current v3 uses `src/report.rs` (search: `impl Serialize for AnalysisReport`) to delegate to `src/machine_contract.rs` (search: `pub(crate) fn serialize_analysis`). Inspect that adapter and its nested serializers before deciding whether a struct change reaches output; a field addition is no longer automatically a top-level JSON addition.

Concrete instance from 2026-05-25 (PR #3): adding `pub(crate) penalty: f64` to `PillarScore` changed the v1 `score.pillars[]` shape from 3 fields (`pillar`, `score`, `findings`) to 4 (adding `penalty`). The PR shipped without flagging because there is no compiler signal — `src/scoring.rs` populated the field; the cascade through `ScoreReport → AnalysisReport → JSON` was invisible. CodeRabbit caught it as a P1 in review.

The failure mode remains: crate-local types can contribute to a public JSON contract. Visibility alone does not establish the change's scope.

**How to apply:**

- Follow the current adapter and nested serialization calls from `AnalysisReport` to the emitted field before changing a report type.
- Check FAMILY-CONTRACT and all five ports for any contracted shape change. The historical local policy is not authority to alter the family schema.
- `src/tests/renderers/pillar_sections.rs` (search: `summary_json_pillar_shape_includes_canonical_fields_with_penalty`) checks the current pillar field set. Field-set tests cover only the objects they assert; check the affected object explicitly.


## Footgun: Digest Helpers That Pull From Registry Defaults Instead Of Findings

**Status:** active | **Created:** 2026-05-27 | **Evidence:** OBSERVED

When a digest helper (e.g. `summary::top_rule_digests` -> `build_rule_digest`) needs per-rule metadata like `severity`, `confidence`, or `pillar`, the registry default (`RuleDefinition.default_severity`) is the *wrong* source for any field the user can override at config time. The user's override applies to emitted findings via `config.severity(rule_id, default)` in `src/config.rs` (search: `pub(crate) fn severity`), but the digest helper reads from the registry and reports the pre-override value. JSON / text / `topRules[]` ends up showing severity X while the same findings carry severity Y, and counts grouped by severity (e.g. `summary.<severity>` totals) disagree with the per-rule digest.

Concrete instance from 2026-05-27 (PR #3): `build_rule_digest` (search: `fn build_rule_digest`) emitted `RuleDigest.severity = definition.default_severity` for the M03 summary v2 enrichment. A user-configured `rules.size.function-length: { threshold: 10, severity: advisory }` produced findings with `severity: advisory`, but `topRules[].severity` showed `warning` (the registry default for `size.function-length`). codex caught it post-commit on b837080.

The same trap exists for any future digest field sourced from `RuleDefinition.*` when the underlying property is configurable via `RuleSetting.*`. `confidence` is currently NOT user-configurable so pulling it from the registry is correct; `severity` (paired with `threshold`, per ADR-011) IS.

**How to apply:**

- For any per-rule digest field, ask: "is this configurable through `rules.<id>.*` in `.gruff-rs.yaml`?" If yes, source it from a representative finding (or `config.<field>(rule_id, default)`), not from `RuleDefinition.default_*`.
- The registry value is the right source ONLY for fields that are immutable at config time: `description`, `pillar` (built-in pillar is fixed), `default_enabled`, `kind` (Rust / Text / Project).
- When the report has findings for the rule, the most reliable source is the first matching finding's field — every finding for the same rule carries the same configured severity (resolved once at rule-emission time).
- Add a contract test that configures an override and asserts the digest matches: PR #3 review comment thread pinned this for `severity`; the pin now lives in `src/tests/scenarios/summary_enrichment.rs` (search: `summary_text_top_rules_severity_reflects_configured_override`).

Related: [[verification]] — "verify bot claims against current code before fixing" — covers the inverse, where a bot points at an already-fixed surface.

## Footgun: HashMap Iteration Leaks Into Deterministic Outputs

**Status:** active | **Created:** 2026-05-27 | **Evidence:** OBSERVED

The config type in `src/config.rs` (search: `pub(crate) struct Config`) stores `rule_settings: HashMap<String, RuleSetting>` and `string_array_options: HashMap<String, Vec<String>>`. Iterating a `HashMap` in Rust produces **non-deterministic** order across runs (even on the same build). Any output that:
- gets compared in snapshot-style tests,
- is consumed by tools that diff two reports,
- is asserted on by CI / dogfood,

must NOT emit data straight from a HashMap iteration. The repo's reports are deterministic by contract, so HashMap iteration is a footgun every time it surfaces into reports / JSON / diagnostics.

Concrete instance from 2026-05-27 (PR #3, post-b837080 review): the diagnostics builder in `src/analysis.rs` (search: `fn excluded_security_rule_diagnostics`) iterated `config.rule_settings` directly and pushed `RunDiagnostic` entries into `report.diagnostics` in HashMap order. Two runs of the same scan with multiple excluded Security/SensitiveData rules emitted the diagnostics in different orders. Fixed by collecting `(rule_id, pillar)` pairs into a `Vec` and `sort_by_key(rule_id)` before constructing diagnostics.

**How to apply:**

- Any function that reads from `config.rule_settings` or `config.string_array_options` and emits output where order matters: collect intermediate keys, `sort` or `sort_by_key`, then iterate the sorted result.
- For dictionary-style state that is ORDER-relevant by design (e.g. `minimum_severity: BTreeMap<String, FailThreshold>`), use `BTreeMap` instead of `HashMap` at the type level. `BTreeMap` iteration is sorted by key.
- When converting a HashMap-sourced field into an output structure, prefer `.iter().collect::<BTreeMap<_, _>>()` over a manual sort if you want both dedup-by-key AND deterministic order.
- For Vec construction from HashMap: build the Vec, then `vec.sort_by_key(...)` — do not rely on HashMap iteration order to "happen to work" on small inputs.

Watch list (HashMap fields in `Config` whose iteration ever surfaces): `rule_settings` (covered above) and `string_array_options` (used by naming rules to merge allowlists — currently consumed via deterministic `string_array_option(rule_id, option)` getter, but flag it if a future change starts iterating the whole map).

## Footgun: Mutation-Step Ordering Decides Whether Deltas Match The Final Report

**Status:** active | **Created:** 2026-05-27 | **Evidence:** OBSERVED

The orchestrator in `src/analysis.rs` (search: `pub(crate) fn run_analysis_in_project`) is a sequence of mutations on a `Vec<Finding>`. Each step (analyse → baseline → dedupe → exclusions → diff filter) reads the *current* state of the vector. Any step that records derived state (counts, deltas, summaries) on its way past captures a value that may be invalidated by a later step. If steps are reordered without re-checking what each one captures, those captured values drift away from the final report and silently lie to downstream consumers.

Concrete instance from 2026-05-27 (PR #3, post-b837080 review): the pipeline was `analyse → resolve_baseline → sort_and_dedupe`. `apply_baseline` computed `perRuleDeltas.introduced` by counting findings not matched by the baseline. Then `sort_and_dedupe_findings` (which exists precisely because raw rule emission can produce duplicate findings by `fingerprint`) collapsed duplicates. Result: `perRuleDeltas.introduced` over-counted by the number of duplicates dropped in the next step. codex caught it post-commit. Fixed by swapping `sort_and_dedupe_findings` ahead of `resolve_baseline`.

Concrete instance from 2026-06-05 (0.3.0 release check): `src/diff.rs` (search: `pub(crate) fn apply_changed_region_filter`) overwrote the pre-baseline severity summary after `--diff-patch` filtered the post-baseline visible findings. With `gate.scope: all`, a changed-region scan with `security.process-command` already in `gruff-baseline.json` rendered `warning 0/0` and exited 0 even though `scope: all` is documented to count new + unchanged findings. Fixed by preserving a pre-baseline finding list in `src/analysis.rs` (search: `let all_findings = findings.clone()`) and recomputing the changed-region `all_findings_summary` from that list via `src/diff.rs` (search: `pub(crate) fn summarize_changed_findings`). Regression coverage: `src/tests/scenarios/diff/filter.rs` (search: `diff_patch_scope_all_gate_counts_baselined_findings_in_changed_region`).

The same trap applies to any future step that derives per-rule / per-pillar / per-severity counts mid-pipeline: if `apply_report_exclusions` or a future suppression-policy step lands between the count and the final report, the count is stale.

**How to apply:**

- When introducing a new mid-pipeline aggregate, audit every step that runs after it. Each subsequent step that mutates `findings` is a potential drift source.
- For changed-region filters, do not rebuild an "all" aggregate from the visible post-baseline report list unless the aggregate is explicitly new-only. `scope: all` needs the pre-baseline list filtered by the same patch/symbol logic.
- Prefer computing aggregates AFTER all mutations are done — at `build_report` time, on the final findings list. Where that is not possible (because an earlier step is the only one with access to the right inputs — e.g. `apply_baseline` needs the baseline entries to compute `removed`), capture only what cannot be reconstructed later and recompute the rest at the end.
- Add a regression test that constructs the failure mode the ordering bug would produce. For the baseline-then-dedupe case, the failing input is "raw findings with duplicates by fingerprint + empty baseline"; the assertion is "introduced count equals final per-rule count". The original pin, `baseline_deltas_do_not_over_count_duplicate_findings`, was rewritten on 2026-09-05 (commit d4515c3) into a baseline tri-state test that no longer builds duplicates, so this order is currently held only by code structure: `src/analysis.rs` (search: `fn analysed_findings`) dedupes inside the call that `run_analysis_in_project` makes before `resolve_run_baseline`. Restore a duplicate-fixture pin before reordering that pipeline.
- When reading `run_analysis_in_project` in code review, treat the comment annotations on the dedupe/baseline order as load-bearing. They are documenting a constraint the code's structure cannot itself enforce.

## Footgun: Shared Analysis Core Must Stay Command-Neutral

**Status:** active | **Created:** 2026-06-05 | **Evidence:** OBSERVED

`src/analysis.rs` (search: `pub(crate) fn run_analysis_in_project`) feeds `analyse`, `report`, `summary`, dashboard scans, and tests. Diagnostics appended there affect every consumer before a command has a chance to choose its own exit semantics. `summary` is explicitly non-gating (`src/main.rs`, search: `RunOutcome::classify(&report, FailThreshold::None, None)`), while `analyse` and `report` opt into gate exits.

Concrete instance from 2026-06-05: adding `gate.scope: new` precondition diagnostics inside `run_analysis_in_project` made `gruff-rs summary` exit 2 when no baseline existed, even though `summary` passes `None` for the gate. The fatal `gate-config-error` diagnostic had already been pushed onto the report, so `RunOutcome::classify` saw a fatal diagnostic before it could ignore the gate. Fixed by moving gate diagnostic injection to `src/analysis.rs` (search: `pub(crate) fn apply_gate_diagnostic`) and calling it only from `src/main.rs` `run_analyse_command` and `run_report`. Regression coverage: `src/tests/config_and_selectors/gate.rs` (search: `shared_analysis_does_not_force_gate_diagnostics_on_summary_consumers`).

**How to apply:**

- Keep `run_analysis_in_project` command-neutral: source/read/parse/config/diff/baseline diagnostics belong there; command policy diagnostics belong at the command boundary.
- Before adding a fatal `RunDiagnostic` in shared analysis, grep all `run_analysis_in_project` consumers and name which commands should inherit it. If any non-gating consumer should not, inject at the command site instead.
- Pair every command-specific diagnostic with a test that exercises a non-gating consumer as well as the gated command path.
