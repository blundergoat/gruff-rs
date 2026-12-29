//! Confirm report and summary views expose the same pillar counts and scoring decisions.
//!
//! These cases protect the fields automation reads and the sections a developer sees while reviewing a score.
//! A hidden finding can still affect the count and grade shown for its pillar.

use super::*;

/// Refuse unranked catalogue pillars and check the terminal order on exact ties.
#[test]
fn terminal_priority_and_examples() {
    use crate::render::terminal::{examples, group};
    for rule in rules::builtin_registry().definitions() {
        assert!(group(rule.pillar).is_some(), "unranked {}", rule.id);
    }
    assert_eq!(group(Pillar::Waste), None);
    let mut first = test_finding("quality", "a.rs", 2, Severity::Warning, Pillar::TestQuality);
    let tied = first.clone();
    first.message = "first".into();
    let findings = vec![
        test_finding("quality", "b.rs", 1, Severity::Warning, Pillar::TestQuality),
        first,
        tied,
        test_finding("size", "b.rs", 1, Severity::Error, Pillar::Size),
        test_finding("security", "z.rs", 1, Severity::Warning, Pillar::Security),
    ];
    let (shown, _) = examples(&findings);
    assert_eq!(
        shown
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect::<Vec<_>>(),
        ["security", "size", "quality", "quality", "quality"]
    );
    assert_eq!(shown[2].message, "first");
    assert_eq!(shown[3].file_path, "a.rs");
    let rule = "docs.missing-public-doc";
    for count in [0, 9, 10, 11] {
        let docs = vec![
            test_finding(
                rule,
                "src/lib.rs",
                1,
                Severity::Advisory,
                Pillar::Documentation
            );
            count
        ];
        let (visible, omitted) = examples(&docs);
        assert_eq!(visible.len(), count.min(10));
        assert_eq!(
            omitted.get(rule).copied().unwrap_or(0),
            count.saturating_sub(10)
        );
    }
}

/// Publish the counts and raw penalty machine-report readers use to explain a pillar score.
#[test]
pub(crate) fn summary_json_pillar_shape_includes_canonical_fields_with_penalty() {
    // The Rust projection supplies the four native fields accepted by the shared v3
    // score-pillar contract. `penalty` is the raw unclamped value subtracted from 100
    // before clamping, so a saturated pillar still surfaces the underlying penalty.
    let mut findings: Vec<Finding> = (0..200)
        .map(|index| {
            test_finding(
                "docs.todo-density",
                &format!("src/many_{index}.rs"),
                1,
                Severity::Advisory,
                Pillar::Documentation,
            )
        })
        .collect();
    findings.push(test_finding(
        "complexity.cyclomatic",
        "src/complex.rs",
        1,
        Severity::Error,
        Pillar::Complexity,
    ));
    let report = sample_report_with(findings, Vec::new());
    let decoded: Value =
        serde_json::from_str(&crate::summary::render(&report, 5, SummaryFormat::Json, 1))
            .expect("summary json");
    assert_eq!(decoded["schemaVersion"], "gruff.summary.v3");
    let pillars = decoded["score"]["pillars"]
        .as_array()
        .expect("pillars array");
    let find_pillar = |slug: &'static str| {
        pillars
            .iter()
            .find(|pillar| pillar["pillar"] == slug)
            .unwrap_or_else(|| panic!("{slug} pillar present"))
    };

    let documentation = find_pillar("documentation");
    let fields: BTreeSet<&str> = documentation
        .as_object()
        .expect("pillar object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = [
        "applicable",
        "findings",
        "grade",
        "penalty",
        "pillar",
        "score",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        fields, expected,
        "JSON pillar must expose the native v3 score fields"
    );

    // Documentation: 200 advisory * (1.0 * 1.0) = 200.0 weight over ten evaluated files, so the
    // ratified curve settles just above the floor at 50.25 rather than clamping to zero.
    assert_eq!(documentation["score"].as_f64(), Some(50.25));
    assert_eq!(documentation["penalty"].as_f64(), Some(200.0));
    // Complexity: 1 error * (12.0 * 1.0) = 12.0 weight, density 1.20, score 53.85.
    let complexity = find_pillar("complexity");
    assert_eq!(complexity["penalty"].as_f64(), Some(12.0));
    assert_eq!(complexity["score"].as_f64(), Some(53.85));
    // Empty pillar still carries `penalty: 0.0` (no negative-zero leak).
    let security = find_pillar("security");
    assert_eq!(security["penalty"].as_f64(), Some(0.0));
    assert_eq!(security["score"].as_f64(), Some(100.0));
}

/// Keep findings outside the standard score from changing the composite.
#[test]
pub(crate) fn non_score_pillars_are_inapplicable_and_excluded_from_composite() {
    // A custom rule emitting `Pillar::Waste` (not in SCORE_PILLARS) must surface in the
    // pillar list with `applicable: false` AND must not drag down `composite`. Otherwise
    // downstream consumers that trust `applicable` recompute a different composite.
    let waste = test_finding(
        "custom.waste",
        "src/wasteful.rs",
        1,
        Severity::Error,
        Pillar::Waste,
    );
    let report = sample_report_with(vec![waste], Vec::new());

    assert_eq!(report.score.composite, Some(100.0));

    let decoded: Value =
        serde_json::from_str(&crate::summary::render(&report, 5, SummaryFormat::Json, 1))
            .expect("summary json");
    let waste_pillar = decoded["score"]["pillars"]
        .as_array()
        .expect("pillars array")
        .iter()
        .find(|pillar| pillar["pillar"] == "waste")
        .expect("waste pillar present");
    assert_eq!(waste_pillar["findings"], 1);
    assert_eq!(waste_pillar["applicable"], false);
    assert_eq!(waste_pillar["penalty"].as_f64(), Some(0.0));
    assert!(waste_pillar["score"].is_null());
    assert!(!decoded["score"]["scoredPillars"]
        .as_array()
        .expect("scored pillars")
        .contains(&json!("waste")));
}

/// Give tied pillars a predictable order based on the names a reader sees.
#[test]
pub(crate) fn pillar_ties_sort_by_canonical_label_not_enum_order() {
    // A tie follows the displayed labels. `complexity` comes before `size` even though Rust declares `Size` first.
    let findings = vec![
        test_finding(
            "size.function-length",
            "src/big.rs",
            1,
            Severity::Warning,
            Pillar::Size,
        ),
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            1,
            Severity::Warning,
            Pillar::Complexity,
        ),
    ];
    let report = sample_report_with(findings, Vec::new());
    let markdown = render_report(&report, OutputFormat::Markdown);

    let complexity_pos = markdown.find("| complexity |").expect("complexity row");
    let size_pos = markdown.find("| size |").expect("size row");
    assert!(
        complexity_pos < size_pos,
        "tied pillars must sort by kebab-case label (complexity < size):\n{markdown}"
    );
}

/// Check that the browser view gives the same pillar breakdown as the native report.
#[test]
pub(crate) fn html_pillars_section_matches_canonical_contract() {
    // Construct a report with multiple pillars at different finding counts so we can verify
    // (1) the seven canonical columns (pillar, grade, score, findings, advisory, warning, error)
    // and (2) the canonical sort order: findings DESC, then pillar ASC.
    let findings = vec![
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            1,
            Severity::Warning,
            Pillar::Complexity,
        ),
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            2,
            Severity::Advisory,
            Pillar::Complexity,
        ),
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            3,
            Severity::Error,
            Pillar::Complexity,
        ),
        test_finding(
            "naming.snake_case",
            "src/named.rs",
            1,
            Severity::Advisory,
            Pillar::Naming,
        ),
        test_finding(
            "docs.missing",
            "src/docs.rs",
            1,
            Severity::Advisory,
            Pillar::Documentation,
        ),
        test_finding(
            "docs.missing",
            "src/docs.rs",
            2,
            Severity::Warning,
            Pillar::Documentation,
        ),
    ];
    let report = sample_report_with(findings, Vec::new());
    let html = render_report(&report, OutputFormat::Html);

    // Canonical table shell: `<table class="pillar-list">` with the seven canonical
    // headers in order. Matches gruff-go / gruff-ts / gruff-py / gruff-php.
    assert!(
        html.contains("<table class=\"pillar-list\">"),
        "missing canonical pillar-list table"
    );
    for header in [
        "<th scope=\"col\">pillar</th>",
        "<th scope=\"col\" class=\"num\">grade</th>",
        "<th scope=\"col\" class=\"num\">score</th>",
        "<th scope=\"col\" class=\"num\">findings</th>",
        "<th scope=\"col\" class=\"num\">advisory</th>",
        "<th scope=\"col\" class=\"num\">warning</th>",
        "<th scope=\"col\" class=\"num\">error</th>",
    ] {
        assert!(
            html.contains(header),
            "missing pillar table header {header:?}"
        );
    }

    // Pillar name cells use the canonical `<td class="pillar-name">` marker (lowercase
    // pillar slug). Cover all three pillars seeded by the fixture.
    for pillar in ["complexity", "documentation", "naming"] {
        let marker = format!("<td class=\"pillar-name\">{pillar}</td>");
        assert!(
            html.contains(&marker),
            "missing pillar-name cell for {pillar}"
        );
    }

    // Card-grid artefacts must not leak: no `<div class="pillar">` cards, no
    // `key`/`val`/`name`/`breakdown` plumbing, no plural severity labels.
    for stale in [
        "<div class=\"pillar\">",
        "class=\"pillar-grid\"",
        "<span class=\"key\">",
        "<div class=\"breakdown\">",
        ">advisories<",
        ">warnings<",
        ">errors<",
    ] {
        assert!(
            !html.contains(stale),
            "stale card-grid markup found: {stale}"
        );
    }

    // Grade is rendered inside a `<span class="grade-pill {letter}">` pill (canonical
    // shape). Spot-check the complexity row's grade-pill exists.
    assert!(
        html.contains("<span class=\"grade-pill "),
        "pillar table should render grades inside .grade-pill"
    );

    // Sort contract: findings DESC, then pillar ASC (matches `pillar_digests` in
    // summary.rs, which is the Phase 2 canonical contract). Complexity has 3 findings
    // (highest), Documentation has 2, Naming has 1.
    let complexity_pos = html
        .find("<td class=\"pillar-name\">complexity</td>")
        .expect("complexity row");
    let documentation_pos = html
        .find("<td class=\"pillar-name\">documentation</td>")
        .expect("documentation row");
    let naming_pos = html
        .find("<td class=\"pillar-name\">naming</td>")
        .expect("naming row");
    assert!(
        complexity_pos < documentation_pos,
        "complexity (3 findings) should come before documentation (2)"
    );
    assert!(
        documentation_pos < naming_pos,
        "documentation (2 findings) should come before naming (1)"
    );

    // The three complexity findings share a total penalty of 12.00. Across ten evaluated files, show 53.85 to two decimal places.
    assert!(
        html.contains(">53.85<"),
        "expected complexity score 53.85 in HTML, html = {html}"
    );

    // Per-severity cells use the tier class only when count > 0; zero stays neutral.
    // Complexity has advisory=1 (note), warning=1 (warn), error=1 (fail).
    assert!(
        html.contains("<td class=\"num note\">1</td>"),
        "expected non-zero advisory cell to carry .note tier class"
    );
    assert!(
        html.contains("<td class=\"num warn\">1</td>"),
        "expected non-zero warning cell to carry .warn tier class"
    );
    assert!(
        html.contains("<td class=\"num fail\">1</td>"),
        "expected non-zero error cell to carry .fail tier class"
    );
    // Naming has advisory=1, warning=0, error=0 — the zero cells must be neutral.
    assert!(
        html.contains("<td class=\"num\">0</td>"),
        "expected zero-count cells to stay neutral (no tier class)"
    );
}

/// Keep a Markdown reader's pillar breakdown aligned with the native report.
#[test]
pub(crate) fn markdown_pillars_section_matches_canonical_contract() {
    // Construct a report with multiple pillars at different finding counts so we can verify
    // (1) the canonical `## Pillars` heading, (2) the seven canonical columns, and
    // (3) the canonical sort: findings DESC, then pillar ASC.
    let findings = vec![
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            1,
            Severity::Warning,
            Pillar::Complexity,
        ),
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            2,
            Severity::Advisory,
            Pillar::Complexity,
        ),
        test_finding(
            "complexity.cyclomatic",
            "src/complex.rs",
            3,
            Severity::Error,
            Pillar::Complexity,
        ),
        test_finding(
            "naming.snake_case",
            "src/named.rs",
            1,
            Severity::Advisory,
            Pillar::Naming,
        ),
        test_finding(
            "docs.missing",
            "src/docs.rs",
            1,
            Severity::Advisory,
            Pillar::Documentation,
        ),
        test_finding(
            "docs.missing",
            "src/docs.rs",
            2,
            Severity::Warning,
            Pillar::Documentation,
        ),
    ];
    let report = sample_report_with(findings, Vec::new());
    let markdown = render_report(&report, OutputFormat::Markdown);

    // Canonical heading.
    assert!(
        markdown.contains("\n## Pillars\n"),
        "missing canonical `## Pillars` heading"
    );

    // Canonical 7-column header + separator (cross-port harmonised contract).
    assert!(
        markdown.contains("| Pillar | Grade | Score | Findings | Advisory | Warning | Error |"),
        "missing canonical pillar table header in markdown:\n{markdown}"
    );
    assert!(
        markdown.contains("| --- | --- | ---: | ---: | ---: | ---: | ---: |"),
        "missing canonical pillar table separator in markdown:\n{markdown}"
    );

    // Score must render with two decimals. The fixture's three complexity findings share one symbol,
    // so clustering bills them once at 12.00 rather than 17.00, scoring 53.85 over ten evaluated files.
    assert!(
        markdown.contains(" 53.85 "),
        "expected complexity score 53.85 in markdown:\n{markdown}"
    );

    // Sort contract: findings DESC, then pillar ASC. Complexity (3 findings) before
    // Documentation (2) before Naming (1). Pillar names appear as the leading column cell
    // (` <name> | `).
    let complexity_pos = markdown
        .find("| complexity |")
        .expect("complexity row in markdown");
    let documentation_pos = markdown
        .find("| documentation |")
        .expect("documentation row in markdown");
    let naming_pos = markdown.find("| naming |").expect("naming row in markdown");
    assert!(
        complexity_pos < documentation_pos,
        "complexity (3 findings) must precede documentation (2)"
    );
    assert!(
        documentation_pos < naming_pos,
        "documentation (2 findings) must precede naming (1)"
    );

    // The Pillars block must appear AFTER the masthead score line and BEFORE the bulleted
    // findings list (consistent with the cross-port layout: header, pillars, findings).
    let score_pos = markdown.find("Score: **").expect("score header");
    let pillars_pos = markdown.find("## Pillars").expect("pillars heading");
    assert!(
        score_pos < pillars_pos,
        "Pillars section must follow the score header"
    );
    let first_finding_pos = markdown
        .find("\n- `")
        .expect("seeded fixture must produce a bulleted finding line");
    assert!(
        pillars_pos < first_finding_pos,
        "Pillars section must precede the findings list"
    );

    // Per-severity counts: complexity has advisory=1, warning=1, error=1.
    assert!(
        markdown.contains("| complexity | F | 53.85 | 3 | 1 | 1 | 1 |"),
        "complexity row should expose the 7 canonical cells exactly:\n{markdown}"
    );
    // Naming has advisory=1, warning=0, error=0 — zero cells must render literally as `0`.
    assert!(
        markdown.contains("| naming | C | 75.00 | 1 | 1 | 0 | 0 |"),
        "naming row should carry zero counts for warning and error:\n{markdown}"
    );
}
