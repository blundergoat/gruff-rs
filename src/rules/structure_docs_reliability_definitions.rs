//! Registry definitions for structure, documentation, and reliability rules.
//!
//! The catalogue supplies stable IDs, descriptions, thresholds, and guidance.
//! Rule listing, generated docs, and the findings shown to CLI and action users all read it.

use super::*;

/// Switch that widens a documentation rule from public functions to every callable; false narrows it back.
/// Its value when config leaves it unset, true for the three documentation rules, comes from `Config::boolean_option_default`.
const EVERY_CALLABLE_OPTIONS: &[OptionDefinition] = &[OptionDefinition {
    name: "everyCallable",
    description: "Check every callable outside test code, not only public API items; true by default, false narrows to public API scope.",
    value_kind: OptionValueKind::Boolean,
}];

pub(crate) const ARCHITECTURE_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "architecture.large-module",
        "Large module",
        Pillar::Design,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::High,
        ARCHITECTURE_LARGE_MODULE_THRESHOLD,
        "Flags modules with more indexed items than the configured threshold.",
    ),
    rule_definition!(
        "architecture.module-fan-out",
        "Module fan-out",
        Pillar::Design,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::High,
        ARCHITECTURE_MODULE_FAN_OUT_THRESHOLD,
        "Flags files that declare many child modules.",
    ),
    rule_definition!(
        "architecture.public-api-surface",
        "Public API surface",
        Pillar::Design,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::High,
        ARCHITECTURE_PUBLIC_API_SURFACE_THRESHOLD,
        "Flags modules with many public exports.",
    ),
];

pub(crate) const COMPLEXITY_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "complexity.cognitive",
        "Cognitive complexity",
        Pillar::Complexity,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::Low,
        COMPLEXITY_COGNITIVE_THRESHOLD,
        "Flags functions with high cognitive complexity.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Match-heavy dispatch functions whose cognitive load is one nested `match` per CLI subcommand or AST node.",
                mitigation: "When the inner value does not depend on the outer arm, match on a tuple of both so one flat `match` replaces the nested ones; a flat `match` counts once however many arms it has.",
            },
        ],
        related: &[
            "complexity.cyclomatic",
            "complexity.nesting-depth",
        ],
    ),
    // Off by default (precision-floor M14): at one and a half times its limit or more it was worth acting on 23 times in
    // 45, under the 0.60 floor, and its not-worth shapes, independent sequential checks and match dispatch, leave no
    // bounded repair. complexity.cognitive covers the same functions and stays on.
    RuleDefinition {
        default_enabled: false,
        ..rule_definition!(
            "complexity.cyclomatic",
            "Cyclomatic complexity",
            Pillar::Complexity,
            RuleKind::Rust,
            Severity::Warning,
            Confidence::High,
            COMPLEXITY_CYCLOMATIC_THRESHOLD,
            "Flags functions with high branch and decision complexity.",
        )
    },
    rule_definition!(
        "complexity.nesting-depth",
        "Nesting depth",
        Pillar::Complexity,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::High,
        COMPLEXITY_NESTING_DEPTH_THRESHOLD,
        "Flags functions with deeply nested control flow.",
    ),
];

pub(crate) const DEAD_CODE_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "dead-code.unused-private-function",
        "Unused private function",
        Pillar::DeadCode,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags private functions with no same-file call sites.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Private functions reached only through macro expansion, generated code, or symbol-name construction that same-file lexical counting cannot see.",
                mitigation: "Prefer an explicit call or registration that leaves a source reference; otherwise add the generated or integration host path to `paths.ignore` in `.gruff-rs.yaml`.",
            },
            FalsePositiveShape {
                shape: "A harness entry attribute whose last segment is neither `test` nor `bench` and does not end in `_test` or `_bench`, such as `#[my_harness::case]`.",
                mitigation: "Add the harness host path to `paths.ignore` in `.gruff-rs.yaml`.",
            },
            FalsePositiveShape {
                shape: "A fn named in an attribute string other than serde's `default`, `deserialize_with`, `serialize_with`, `with` and `skip_serializing_if`, such as `#[serde(getter = \"read_inner\")]`.",
                mitigation: "Call the fn from code the scan can see, or add the host path to `paths.ignore` in `.gruff-rs.yaml`.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "dead-code.unused-private-item-candidate",
        "Unused private item candidate",
        Pillar::DeadCode,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::Medium,
        None,
        "Flags private items whose names are not referenced elsewhere in discovered Rust sources.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Items referenced only via macros or via a build-script-generated file the discovery layer did not see (e.g. proc-macro-generated names).",
                mitigation: "Add the generating path to `paths.ignore` in `.gruff-rs.yaml`, or document with an `exclude:` entry naming the path.",
            },
            FalsePositiveShape {
                shape: "Narrow path or diff runs that do not cover every discoverable Rust source under the selected project root cannot prove an item is unused across the crate.",
                mitigation: "The rule is suppressed on partial-context runs with a `partial-context-rule-suppressed` diagnostic; run `gruff-rs analyse .` from the selected project root for authoritative dead-code signal.",
            },
            FalsePositiveShape {
                shape: "Items exported through FFI/plugin attributes or explicitly kept with `#[allow(dead_code)]`.",
                mitigation: "The rule skips `#[no_mangle]`, `#[export_name]`, `#[pymodule]`, `#[pyfunction]`, and explicit `allow(dead_code)` contexts; use those only where the external entry point or macro contract is real.",
            },
        ],
        related: &["dead-code.unused-private-function"],
    ),
];

pub(crate) const DEPENDENCY_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "dependency.duplicate-locked-version",
        "Duplicate locked dependency version",
        Pillar::Security,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::High,
        DEPENDENCY_DUPLICATE_LOCKED_VERSION_THRESHOLD,
        "Flags packages locked at more versions than the configured threshold.",
    ),
    rule_definition!(
        "dependency.git-source",
        "Git dependency source",
        Pillar::Security,
        RuleKind::Project,
        Severity::Warning,
        Confidence::High,
        None,
        "Flags dependencies sourced directly from git repositories.",
    ),
    rule_definition!(
        "dependency.git-unpinned-revision",
        "Git dependency without fixed revision",
        Pillar::Security,
        RuleKind::Project,
        Severity::Warning,
        Confidence::High,
        None,
        "Flags git dependencies that do not pin a fixed rev.",
    ),
    rule_definition!(
        "dependency.missing-package-metadata",
        "Missing package metadata",
        Pillar::Documentation,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags packages missing description or license metadata.",
    ),
    rule_definition!(
        "dependency.wildcard-version",
        "Wildcard dependency version",
        Pillar::Security,
        RuleKind::Project,
        Severity::Warning,
        Confidence::High,
        None,
        "Flags dependency requirements that use wildcard versions.",
    ),
];

pub(crate) const DOCUMENTATION_AND_DESIGN_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "docs.missing-public-doc",
        "Missing public documentation",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags public Rust API items, methods that a public trait declares included, without attached outer rustdoc (`///`, `/** */` or a `#[doc = …]` attribute). For adjacent `//` comments, suggests converting the existing text; with `everyCallable`, also private and crate-visible functions, impl methods and trait methods, trait implementation methods included, and closures bound to `const` or `static` items, outside test code.",
        options: EVERY_CALLABLE_OPTIONS,
        false_positives: &[
            FalsePositiveShape {
                shape: "Public items generated for a bridge or macro contract whose user-facing documentation lives on the generating interface rather than the emitted declaration.",
                mitigation: "Attach a concise outer rustdoc comment to the emitted item when possible; otherwise exclude only the generated host path with a documented reason.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "docs.missing-readme",
        "Missing README",
        Pillar::Documentation,
        RuleKind::Project,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags projects without a root README file.",
    ),
    rule_definition!(
        "docs.commented-out-code",
        "Commented-out code",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::Medium,
        None,
        "Flags comments whose payload looks like a disabled Rust statement or item.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Explanatory prose that is itself valid Rust, such as `// return early;` beside a loop: it begins with a keyword, ends with statement punctuation and parses.",
                mitigation: "Rewrite the comment as intent-focused prose instead of code-shaped text, or exclude the exact reviewed path when executable-looking notation is required.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "docs.weak-safety-rationale",
        "Weak SAFETY rationale",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags unsafe blocks whose nearby SAFETY: rationale is too short or vague.",
        false_positives: &[
            FalsePositiveShape {
                shape: "A short project-conventional SAFETY note relies on an invariant documented on a nearby type or constructor that the local word-count heuristic cannot connect.",
                mitigation: "Restate the load-bearing invariant beside the unsafe block so the rationale stands alone for review.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "docs.missing-errors-section",
        "Missing # Errors rustdoc section",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags documented, externally public Result-returning functions without an error contract, excluding `Result<T, Infallible>` and `Result<T, !>`.",
    ),
    rule_definition!(
        "docs.missing-panics-section",
        "Missing # Panics rustdoc section",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::High,
        None,
        "Flags documented public functions with runtime `panic!`, `assert!`, `assert_eq!`, `assert_ne!`, `unwrap`, `expect`, `unwrap_err` or `expect_err` and no panic contract.",
    ),
    rule_definition!(
        "docs.missing-safety-section",
        "Missing # Safety rustdoc section",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::High,
        None,
        "Flags public `unsafe fn` / `unsafe trait` items without a # Safety rustdoc section.",
    ),
    rule_definition!(
        "docs.missing-param-doc",
        "Missing parameter rustdoc",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::Medium,
        None,
        "Flags public functions whose rustdoc lacks per-parameter documentation; with `everyCallable`, also documented private and crate-visible functions and impl methods and closures bound to `const` or `static` items.",
        options: EVERY_CALLABLE_OPTIONS,
        false_positives: &[
            FalsePositiveShape {
                shape: "Rustdoc explains several parameters collectively with domain terms but does not repeat each identifier as a complete word.",
                mitigation: "Mention each parameter name in prose or an `# Arguments` section while keeping the explanation focused on meaning and constraints.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "docs.missing-return-doc",
        "Missing return rustdoc",
        Pillar::Documentation,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::Medium,
        None,
        "Flags documented functions whose rustdoc lacks a return description. By default, this includes private functions, item-bound closures, unit and diverging returns, and the success case of a `Result`.",
        options: EVERY_CALLABLE_OPTIONS,
        false_positives: &[
            FalsePositiveShape {
                shape: "The summary implies the returned value through domain language without a `# Returns` heading, a return-value verb, an opening `Return`, `Create`, `Creates`, `Get` or `Gets` followed by the value it names, an opening such as `Checks if` or `Whether` on a `bool` result, a `-> Self` signature, or a `&self` getter summary that names the fn's final word.",
                mitigation: "State what the function returns in prose or an explicit `# Returns` section, including meaningful empty or boundary cases.",
            },
            FalsePositiveShape {
                shape: "A `&self` getter whose noun-phrase summary names its value in other words (`/// Shell override passed through the CLI.` on `fn command`), or whose summary opens with the fn's own name, an action verb such as `Removes`, or a plural noun such as `Bytes remaining in the buffer.`, or opens with a verb that does not read a value and puts an article before the named value, as `Wrap the output in a table.` does on `fn table`.",
                mitigation: "Name the returned value using the fn's final word, or open the summary with `Return`, `Returns` or `Get`.",
            },
        ],
        related: &[],
    ),
];

pub(crate) const CONCURRENCY_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "concurrency.blocking-call-in-async",
        "Blocking call in async function",
        Pillar::Maintainability,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::Medium,
        None,
        "Flags narrow blocking call patterns inside async functions.",
        false_positives: &[
            FalsePositiveShape {
                shape: "A blocking call in an async function while nothing else shares the executor, such as `main` opening its only connection or reading a config file at start-up.",
                mitigation: "Move the call into a synchronous function that runs before the runtime starts, or into `spawn_blocking`.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "concurrency.lock-across-await",
        "Lock guard across await",
        Pillar::Maintainability,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::Medium,
        None,
        "Flags lock guard bindings that appear to live across an await point.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Bindings that copy a value out of the guard at once, such as `let count = *state.lock().unwrap();`, before any later await.",
                mitigation: "Bind the guard on its own line, copy the value out of it, then call `drop(guard)` on a separate line before the await.",
            },
        ],
        related: &["concurrency.blocking-call-in-async"],
    ),
];

pub(crate) const ERROR_HANDLING_RULES: &[RuleDefinition] = &[
    rule_definition!(
        "error-handling.production-panic",
        "Production panic",
        Pillar::Maintainability,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::Medium,
        None,
        "Flags panic! calls in non-test functions without a local invariant comment or a description of the panic in the rustdoc.",
        false_positives: &[
            FalsePositiveShape {
                shape: "A `panic!` whose trigger is explained in an ordinary comment beside it is still reported, because the rule accepts only the rustdoc and comments that start with `PANIC:` or `INVARIANT:`.",
                mitigation: "State the documented condition beside the `panic!` in a `// PANIC:` or `// INVARIANT:` comment.",
            },
            FalsePositiveShape {
                shape: "A `panic!` in a test helper is still reported when no test gate, such as `#[cfg(test)]`, stands on the helper or on the `mod` declarations that load it.",
                mitigation: "Put `#[cfg(test)]` on the helper itself when it is only used by tests.",
            },
        ],
        related: &[],
    ),
    rule_definition!(
        "error-handling.unimplemented-placeholder",
        "Unimplemented placeholder",
        Pillar::Maintainability,
        RuleKind::Rust,
        Severity::Warning,
        Confidence::High,
        None,
        "Flags todo! and unimplemented! placeholders in non-test functions.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Test support code outside a `tests/` path, such as `src/test_utils.rs`, whose placeholder never ships but whose `mod` declaration has no test gate.",
                mitigation: "Put `#[cfg(test)]` on its `mod` declaration, move it under `tests/`, or add its exact path to `paths.ignore` in `.gruff-rs.yaml`.",
            },
            FalsePositiveShape {
                shape: "A placeholder inside a code-generating macro other than `quote!` or `quote_spanned!`, whose tokens are emitted rather than run.",
                mitigation: "Build the tokens with `quote!`, or add the generator's path to `paths.ignore` in `.gruff-rs.yaml`.",
            },
        ],
        related: &[],
    ),
];
