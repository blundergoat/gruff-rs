use super::*;

pub(crate) const WASTE_RULES: &[RuleDefinition] = &[
    RuleDefinition {
        default_enabled: false,
        ..rule_definition!(
            "waste.unnecessary-clone-candidate",
            "Unnecessary clone candidate",
            Pillar::Maintainability,
            RuleKind::Rust,
            Severity::Advisory,
            Confidence::High,
            None,
            "Flags clone calls that may be avoidable.",
        )
    },
    rule_definition!(
        "waste.unwrap-expect",
        "Unwrap or expect",
        Pillar::Maintainability,
        RuleKind::Rust,
        Severity::Advisory,
        Confidence::Medium,
        None,
        "Flags runtime unwrap and expect calls outside test code. Compile-time const and static initializers are exempt.",
        false_positives: &[
            FalsePositiveShape {
                shape: "Owned values consumed via `.unwrap_or_default()` or other infallible variants the regex cannot distinguish from `.unwrap()`.",
                mitigation: "Rule already skips `unwrap_or`/`unwrap_or_default`/`unwrap_or_else`; if a real false positive lands, file with the call shape so the carve-out can be extended.",
            },
        ],
        related: &["test-quality.unwrap-in-test"],
    ),
];
