//! Shared constructors and predicates for built-in source checks.
//!
//! Rule modules use these helpers to create deterministic findings, classify
//! source shapes, and keep sensitive source values out of user-facing reports.

use super::*;

/// Check whether nearby source documents a deliberate panic or invariant.
/// Rules use this signal to avoid asking users to change already-explained behavior.
///
/// Returns true when any line of `source` contains `PANIC:` or `INVARIANT:`, even outside a comment; false otherwise.
pub(crate) fn has_nearby_invariant_comment(source: &str) -> bool {
    source
        .lines()
        .any(|line| line.contains("PANIC:") || line.contains("INVARIANT:"))
}

/// Detect an assertion that proves only a literal or its unchanged binding.
/// Call this on masked test source so commented examples do not become user findings.
///
/// Returns true when `source` has `assert!(true)` or `assert!(false)`, or an `assert_eq!` of two identical digit-only or quoted literals.
/// The `assert_eq!` must end right after its second literal, without a trailing comma or message, and no literal may contain its own quote.
/// It is also true when `has_literal_binding_tautology` finds a literal binding asserted unchanged within its textual window.
pub(crate) fn has_trivial_assertion(source: &str) -> bool {
    let literal_assert = static_regex(&TRIVIAL_ASSERT_REGEX, r"\bassert!\s*\(\s*(true|false)\s*\)");
    // A literal assertion gives the user no confidence that application behavior works.
    if literal_assert.is_match(source) {
        return true;
    }

    let same_literal = static_regex(
        &SAME_LITERAL_ASSERT_REGEX,
        r#"\bassert_eq!\s*\(\s*([0-9]+|"[^"]*"|'[^']*')\s*,\s*([0-9]+|"[^"]*"|'[^']*')\s*\)"#,
    );
    let has_same_literal = same_literal.captures_iter(source).any(|captures| {
        captures.get(1).map(|left| left.as_str()) == captures.get(2).map(|right| right.as_str())
    });
    // Equal literal arguments exercise the assertion macro, not the user's code.
    if has_same_literal {
        return true;
    }

    has_literal_binding_tautology(source)
}

/// Detect an immutable literal binding asserted unchanged before a later `let` with a value mentions its name.
/// This catches tests such as `let answer = 42; assert_eq!(answer, 42)` without guessing about computed values.
///
/// `source` is the test text to search; only an immutable `let` of `true`, `false` or a number literal can count.
/// Returns true when such a binding meets an `assert_eq!` against its literal inside the window `literal_is_asserted_before_shadow` checks.
fn has_literal_binding_tautology(source: &str) -> bool {
    let binding = static_regex(
        &LITERAL_BINDING_REGEX,
        r"\blet\s+(mut\s+)?([A-Za-z_]\w*)\s*(?::[^=;\n]+)?=\s*(true|false|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?)\s*;",
    );
    binding.captures_iter(source).any(|captures| {
        // Mutable bindings may change before the assertion, so users should not see a tautology finding.
        if captures.get(1).is_some() {
            return false;
        }
        // Missing regex groups cannot identify a binding and assertion pair for the user.
        let (Some(name), Some(literal), Some(whole)) =
            (captures.get(2), captures.get(3), captures.get(0))
        else {
            return false;
        };
        literal_is_asserted_before_shadow(&source[whole.end()..], name.as_str(), literal.as_str())
    })
}

/// Check whether a literal binding is asserted before a later `let` with a value mentions the same name.
/// Conservative misses are preferred because a false finding would ask the user to rewrite a meaningful test.
///
/// `rest` is the source after the binding, `name` is the bound identifier, and `literal` is its value as written.
/// Returns true when `assert_eq!` compares `name` with `literal`, in either order, before the next `let` that mentions `name` ahead of an `=`.
/// Returns false safely if `name` or `literal` is too large to compile into a bounded regex.
///
/// The window is textual, so a `let name;` with no value does not end it, while `name` in a later `let` type annotation does.
fn literal_is_asserted_before_shadow(rest: &str, name: &str, literal: &str) -> bool {
    let escaped_name = regex::escape(name);
    let escaped_literal = regex::escape(literal);

    // A later binding ends the safe comparison window because the assertion may refer to a different user value.
    let Ok(shadow) = Regex::new(&format!(r"\blet\b[^;=]*\b{escaped_name}\b[^;=]*=")) else {
        return false;
    };
    let window_end = shadow.find(rest).map_or(rest.len(), |found| found.start());

    let Ok(assertion) = Regex::new(&format!(
        r"\bassert_eq!\s*\(\s*(?:\b{escaped_name}\b\s*,\s*\b{escaped_literal}\b|\b{escaped_literal}\b\s*,\s*\b{escaped_name}\b)\s*[,)]"
    )) else {
        return false;
    };
    assertion.is_match(&rest[..window_end])
}

/// Describe the common fields needed to show a source-level finding to the user.
///
/// Rule helpers add confidence and metadata before the finding reaches a renderer.
/// An absent line means the issue applies to the file rather than one source line.
pub(crate) struct SimpleFindingDescriptor<'a> {
    pub(crate) rule_id: &'a str,
    pub(crate) message: String,
    pub(crate) file: &'a SourceFile,
    pub(crate) line: Option<usize>,
    pub(crate) severity: Severity,
    pub(crate) pillar: Pillar,
}

/// Build a source-level finding with high confidence and empty metadata.
/// Use this when the user only needs the rule message and location.
///
/// `descriptor` supplies the rule id, message, file, optional line, severity and pillar.
/// Returns the finding with no symbol, no remediation and empty metadata.
pub(crate) fn finding(descriptor: SimpleFindingDescriptor<'_>) -> Finding {
    finding_with_metadata(descriptor, json!({}))
}

/// Build a source-level finding with rule-specific metadata for reports and UI details.
/// Empty metadata means the finding has no safe supplemental values to display.
///
/// `descriptor` supplies the rule id, message, file, optional line, severity and pillar; `metadata` is attached as given.
/// Returns a high-confidence finding with no symbol and no remediation.
pub(crate) fn finding_with_metadata(
    descriptor: SimpleFindingDescriptor<'_>,
    metadata: Value,
) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: descriptor.rule_id.to_string(),
        message: descriptor.message,
        file_path: descriptor.file.display_path.clone(),
        line: descriptor.line,
        severity: descriptor.severity,
        pillar: descriptor.pillar,
        confidence: Confidence::High,
        // File-level helper findings have no parsed symbol to show in the user's report.
        symbol: None,
        // The calling rule's message is complete, so the shared default adds no remediation text.
        remediation: None,
        metadata,
    })
}

/// Describe a measured limit in the stable metadata shape shown by threshold-based rules.
/// Users see the measured value, configured threshold, unit, and comparison direction.
///
/// Returns a JSON object holding `measured`, `threshold` and `unit` as given, with `direction` always set to `above`.
pub(crate) fn threshold_metadata(measured: usize, threshold: usize, unit: &str) -> Value {
    json!({
        "measured": measured,
        "threshold": threshold,
        "unit": unit,
        "direction": "above"
    })
}

/// Describe a finding attached to one parsed function or block.
///
/// The block supplies the symbol and first line shown to the user.
/// Rule helpers add confidence, remediation, and metadata before rendering.
pub(crate) struct BlockFindingDescriptor<'a> {
    pub(crate) rule_id: &'a str,
    pub(crate) message: String,
    pub(crate) file: &'a SourceFile,
    pub(crate) block: &'a FunctionBlock,
    pub(crate) severity: Severity,
    pub(crate) pillar: Pillar,
}

/// Build a high-confidence block finding with no supplemental metadata.
/// Use this for a user-facing issue whose message and symbol carry the full explanation.
///
/// `descriptor` supplies the rule id, message, file, function block, severity and pillar.
/// Returns the finding at the block's declaration line with the block's name as symbol, no remediation and empty metadata.
pub(crate) fn block_finding(descriptor: BlockFindingDescriptor<'_>) -> Finding {
    block_finding_with_metadata(descriptor, json!({}))
}

/// Build a high-confidence block finding with safe rule-specific metadata.
/// Empty metadata means reports show only the message, symbol, and location.
///
/// `descriptor` supplies the rule id, message, file, function block, severity and pillar; `metadata` is attached as given.
/// Returns a high-confidence finding at the block's declaration line, with the block's name as symbol and no remediation.
pub(crate) fn block_finding_with_metadata(
    descriptor: BlockFindingDescriptor<'_>,
    metadata: Value,
) -> Finding {
    block_finding_with_extras(
        descriptor,
        BlockFindingExtras {
            confidence: Confidence::High,
            // The calling block rule's message already gives the user its default remediation context.
            remediation: None,
            metadata,
        },
    )
}

/// Hold optional presentation details for a block finding.
///
/// Rules use these fields when users need calibrated confidence, remediation, or metadata.
/// `None` remediation means the rule message already gives sufficient guidance.
pub(crate) struct BlockFindingExtras {
    pub(crate) confidence: Confidence,
    pub(crate) remediation: Option<String>,
    pub(crate) metadata: Value,
}

/// Build a block finding with explicitly selected confidence and presentation details.
/// This is the final shared step before the finding enters the user's report.
///
/// `descriptor` gives the rule id, message, file, block, severity and pillar; `extras` gives the confidence, remediation and metadata.
/// Returns the finding at the block's declaration line, with the block's name as its symbol.
pub(crate) fn block_finding_with_extras(
    descriptor: BlockFindingDescriptor<'_>,
    extras: BlockFindingExtras,
) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: descriptor.rule_id.to_string(),
        message: descriptor.message,
        file_path: descriptor.file.display_path.clone(),
        line: Some(descriptor.block.declaration_line),
        severity: descriptor.severity,
        pillar: descriptor.pillar,
        confidence: extras.confidence,
        symbol: Some(descriptor.block.name.clone()),
        remediation: extras.remediation,
        metadata: extras.metadata,
    })
}

/// Find the first one-based line containing text for a user-visible location.
/// `None` means the requested text does not occur in the scanned source.
///
/// Returns the one-based number of the first line of `source` containing `needle`, or `None` when no line does.
#[allow(dead_code)]
pub(crate) fn first_matching_line(source: &str, needle: &str) -> Option<usize> {
    source
        .lines()
        .enumerate()
        .find_map(|(index, line)| line.contains(needle).then_some(index + 1))
}

/// Select a zero-payload marker from detector-owned categories after matched source text has been classified.
///
/// Reports receive only these markers; source text never becomes user-facing metadata.
/// Category variants explain the remediation users need without revealing matched characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SensitiveDisplayMarker<'a> {
    Generic,
    AwsAccessKey,
    PrivateKey,
    Jwt,
    GcpServiceAccount,
    ProtectedIdentifier(&'a str),
    ConnectionString(&'a str),
}

impl SensitiveDisplayMarker<'_> {
    /// Render the zero-payload text serialized in a sensitive finding's metadata.
    /// Category and scheme values come from detector constants or accepted regex alternatives.
    ///
    /// Returns a bracketed marker of `redacted` alone for `Generic`, else `redacted`, a colon and the detector class, such as `redacted:jwt`.
    /// A `ProtectedIdentifier` marker's class is its category, and a `ConnectionString` marker adds a colon and its scheme after its class.
    pub(crate) fn render(self) -> String {
        match self {
            // Generic token and entropy matches reveal no narrower detector class.
            Self::Generic => "[redacted]".to_string(),
            // AWS access-key matches expose the credential class but no key characters.
            Self::AwsAccessKey => "[redacted:aws-access-key]".to_string(),
            // Private-key matches expose the material class but no header or body bytes.
            Self::PrivateKey => "[redacted:private-key]".to_string(),
            // JWT matches expose the token class but no encoded segment bytes.
            Self::Jwt => "[redacted:jwt]".to_string(),
            // GCP service-account matches expose the provider class but no key fields.
            Self::GcpServiceAccount => "[redacted:gcp-service-account]".to_string(),
            // PHI markers expose only the detector-owned identifier category.
            Self::ProtectedIdentifier(category) => format!("[redacted:{category}]"),
            // Connection markers expose only the regex-approved public URL scheme.
            Self::ConnectionString(scheme) => {
                format!("[redacted:connection-string:{scheme}]")
            }
        }
    }
}

/// Decide whether `value` meets the length, character-variety, and Shannon-entropy bars for a secret candidate.
///
/// Both thresholds (`min_length`, `min_entropy`) come from configured detector parameters; inert shapes are filtered later.
/// Variety follows FAMILY-CONTRACT section 12 (one ASCII letter and one ASCII digit), so lowercase-and-digit keys report across ports.
///
/// Returns true when `value` has at least `min_length` chars, an ASCII letter, an ASCII digit, and entropy at least `min_entropy`.
pub(crate) fn is_high_entropy(value: &str, min_length: usize, min_entropy: f64) -> bool {
    // Short values do not meet the detector's minimum evidence bar for a user finding.
    if value.chars().count() < min_length {
        return false;
    }
    let has_upper = value
        .chars()
        .any(|character| character.is_ascii_uppercase());
    let has_lower = value
        .chars()
        .any(|character| character.is_ascii_lowercase());
    let has_digit = value.chars().any(|character| character.is_ascii_digit());
    (has_upper || has_lower) && has_digit && shannon_entropy(value) >= min_entropy
}

/// Measure Shannon entropy so generated-looking values can be separated from ordinary user text.
///
/// Returns the entropy of `value` in bits per character, from its character frequencies; an empty `value` gives 0.
pub(crate) fn shannon_entropy(value: &str) -> f64 {
    // The frequency table starts empty because every count must come from the candidate currently being classified.
    let mut counts: HashMap<char, usize> = HashMap::new();
    // Character frequencies provide the distribution used by the detector's entropy score.
    for character in value.chars() {
        *counts.entry(character).or_default() += 1;
    }
    let length = value.chars().count() as f64;
    counts
        .values()
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

/// Recognise integrity hashes that users intentionally commit in lockfiles and manifests.
/// Their digest bodies look secret-like, but the public prefix makes their purpose explicit.
///
/// Returns true when `value` starts with `sha1-`, `sha256-`, `sha384-`, `sha512-` or `sri-`; the digest body is not checked.
pub(crate) fn is_integrity_hash(value: &str) -> bool {
    const PREFIXES: &[&str] = &["sha1-", "sha256-", "sha384-", "sha512-", "sri-"];
    PREFIXES.iter().any(|prefix| value.starts_with(prefix))
}

/// Check a complete literal before the scanner raises an entropy warning.
/// Empty content matches no exception; accepting a shape does not prove the value is public.
///
/// Returns true when `value` is exactly a listed encoding alphabet or wholly matches a listed public URL, client id, key name or file name.
/// It is also true for a bounded help route or clinical code and for a readable structured name; false leaves the value eligible.
pub(crate) fn is_structured_high_entropy_non_secret(value: &str) -> bool {
    const ALPHABETS: &[&str] = &[
        "abcdefghijklmnopqrstuvwxyz0123456789",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_",
        "abcdefghijklmnopqrstuvwxyz0123456789-_",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRTUVWXY23456789",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_",
    ];
    static PUBLIC_FORMAT: OnceLock<Regex> = OnceLock::new();
    ALPHABETS.contains(&value)
        || static_regex(
            &PUBLIC_FORMAT,
            r"^(?:https://entra\.microsoft\.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Credentials/appId/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/isMSAApp~/false\?Microsoft_AAD_IAM_legacyAADRedirect=true|security\.access_token_handler\.oidc\.signature\.(?:ES|RS|PS)(?:256|384|512)|[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com|soljson-v[0-9]+\.[0-9]+\.[0-9]+\+commit\.[0-9a-f]{8}\.js|https://github\.com/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9][A-Za-z0-9._-]{0,99}/commit/[0-9a-f]{40})$",
        ).is_match(value)
        || is_bounded_public_entropy_format(value)
        || is_structured_entropy_name(value)
}

/// Keep established help routes and clinical codes quiet only when every word fits their complete format.
/// An unmatched or malformed value stays eligible for entropy scoring.
///
/// Returns true when `value` is wholly a help article, section or category route or a `PH_` or `PHVS_` HL7 code and every title word passes.
/// An article title may also use the joiners `a`, `to` and `in`; other words need 3 to 32 letters in a case `has_entropy_word_case` accepts.
fn is_bounded_public_entropy_format(value: &str) -> bool {
    static HELP_ARTICLE: OnceLock<Regex> = OnceLock::new();
    // A stored relative help link uses its own title grammar after the complete route matches.
    if let Some(article) = static_regex(
        &HELP_ARTICLE,
        r"^/hc/[a-z]{2}-[a-z]{2}/articles/[0-9]{12,13}-([A-Za-z]+(?:-[A-Za-z]+)*)$",
    )
    .captures(value)
    {
        // Only the approved short joiners may accompany otherwise bounded title words.
        return article[1].split('-').all(|word| {
            matches!(word, "a" | "to" | "in")
                || ((3..=32).contains(&word.len()) && has_entropy_word_case(word))
        });
    }
    static HELP_ROUTE: OnceLock<Regex> = OnceLock::new();
    static CLINICAL_CODE: OnceLock<Regex> = OnceLock::new();
    let formats = [
        static_regex(
            &HELP_ROUTE,
            r"^/hc/[a-z]{2}-[a-z]{2}/(?:sections|categories)/[0-9]{12}-([A-Za-z]+(?:-[A-Za-z]+)*)$",
        ),
        static_regex(&CLINICAL_CODE, r"^(?:PH|PHVS)_([A-Za-z]+)_HL7_V[0-9]{1,4}$"),
    ];
    // Either recognized format must account for the complete literal the user committed.
    formats.iter().any(|pattern| {
        // A missing match or an opaque label cannot grant an exception to the value.
        pattern.captures(value).is_some_and(|matched| {
            matched[1]
                .split('-')
                .all(|word| (3..=32).contains(&word.len()) && has_entropy_word_case(word))
        })
    })
}

/// Decide whether a letter run reads as an ordinary word or a compound name before granting a name exception.
///
/// Returns true when `word` is lowercase after optional capitals, all capitals, or a camel-case compound of parts of three or more letters.
fn has_entropy_word_case(word: &str) -> bool {
    static WORD_CASE: OnceLock<Regex> = OnceLock::new();
    static_regex(
        &WORD_CASE,
        r"^(?:[A-Z]*[a-z]+|[A-Z]+|(?:[a-z]{3,}|[A-Z]{3,}|[A-Z][a-z]{2,})(?:[A-Z][a-z]{2,}|[A-Z]{3,})+)$",
    ).is_match(word)
}

/// Recognize readable names and repository paths without letting their words hide an opaque tail.
/// At least two word segments must supply a strict letter majority; empty or malformed names remain eligible for scoring.
///
/// Returns true when every segment of `value` passes `entropy_segment_word_letters` and both bars above hold; false otherwise.
/// One leading `../../`, `../`, `./` or `/` is ignored, followed by one optional leading `.` before an ASCII alphanumeric character;
/// segments are split on `/`, `.`, `_` and `-`, and other punctuation fails the name.
fn is_structured_entropy_name(value: &str) -> bool {
    static NAME_SHAPE: OnceLock<Regex> = OnceLock::new();
    // A committed path may start with up to two parent components, `./`, or `/`, then one hidden-entry `.` prefix.
    let after_dir_prefix = value
        .strip_prefix("../../")
        .or_else(|| value.strip_prefix("../"))
        .or_else(|| value.strip_prefix("./"))
        .or_else(|| value.strip_prefix('/'))
        .unwrap_or(value);
    let normalized = after_dir_prefix
        .strip_prefix('.')
        .filter(|rest| {
            rest.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
        })
        .unwrap_or(after_dir_prefix);
    // Missing segments or other punctuation keep the value eligible for a warning.
    if !static_regex(&NAME_SHAPE, r"^[A-Za-z0-9]+(?:[/._-]+[A-Za-z0-9]+)+$").is_match(normalized) {
        return false;
    }
    let mut alphanumeric_count = 0;
    let mut word_letter_count = 0;
    let mut word_segment_count = 0;
    // Readable directories do not excuse a random-looking filename; check each populated part independently.
    for segment in normalized
        .split(['/', '.', '_', '-'])
        .filter(|part| !part.is_empty())
    {
        // A rejected segment prevents the whole value from receiving the public-name exception.
        let Some(segment_word_letters) = entropy_segment_word_letters(segment) else {
            return false;
        };
        alphanumeric_count += segment.len();
        word_letter_count += segment_word_letters;
        word_segment_count += usize::from(segment_word_letters > 0);
    }
    word_segment_count >= 2 && word_letter_count * 2 > alphanumeric_count
}

/// Count readable word letters without accepting an opaque suffix in the same populated ASCII segment.
/// A zero count supplies no word evidence; None rejects the whole name and keeps it eligible for scoring.
///
/// Returns the number of letters of `segment` in runs of three or more, zero for a code, timestamp or short number, or `None` to reject it.
/// It rejects a segment over 32 bytes, more than two digit runs, an over-long digit run, or a letter run that is too short or oddly cased.
fn entropy_segment_word_letters(segment: &str) -> Option<usize> {
    static SHORT_CODE: OnceLock<Regex> = OnceLock::new();
    static RUNS: OnceLock<Regex> = OnceLock::new();
    // Long undivided segments can hold opaque values, so they remain eligible for a warning.
    if segment.len() > 32 {
        return None;
    }
    // Model codes and timestamps may occur in public paths but contribute no readable-word evidence.
    if static_regex(
        &SHORT_CODE,
        r"^(?:[vVxXrR][0-9]{1,4}|[0-9]{1,4}[bBeE]|[aA][0-9]{1,4}[bB]|FP[0-9]{1,4}|i18n|ec2|[mMtT][0-9]{2,3}|[0-9]{8}T[0-9]{4}(?:[0-9]{2})?Z)$",
    )
    .is_match(segment)
    {
        return Some(0);
    }
    let (digits, letters): (Vec<_>, Vec<_>) = static_regex(&RUNS, r"[A-Za-z]+|[0-9]+")
        .find_iter(segment)
        .map(|part| part.as_str())
        .partition(|part| part.as_bytes()[0].is_ascii_digit());
    // A standalone short number can label a version; numbers mixed with words need tighter bounds.
    let max_digits = if letters.is_empty() { 6 } else { 4 };
    // Repeated or long number runs prevent the name from receiving an exception.
    if digits.len() > 2 || digits.iter().any(|part| part.len() > max_digits) {
        return None;
    }
    // Short labels may occur alone, but short letters interleaved with numbers do not establish a readable name.
    let min_letters = if digits.is_empty() { 1 } else { 3 };
    // Arbitrary case changes keep the value eligible for a warning.
    if letters
        .iter()
        .any(|part| part.len() < min_letters || !has_entropy_word_case(part))
    {
        return None;
    }
    Some(
        letters
            .iter()
            .filter(|part| part.len() >= 3)
            .map(|part| part.len())
            .sum(),
    )
}

/// Recognise analyser calibration fixtures that intentionally contain patterns users should normally fix.
/// Excluding them keeps self-analysis results focused on production behavior rather than the rule corpus.
///
/// Returns true when `display_path`, read with forward slashes, is under `tests/calibration/` or is a `calibration_extras.rs` file.
pub(crate) fn path_is_calibration_fixture(display_path: &str) -> bool {
    let normalized = display_path.replace('\\', "/");
    // Files under the calibration tree are deliberate positive and negative rule examples.
    if normalized.contains("/tests/calibration/") || normalized.starts_with("tests/calibration/") {
        return true;
    }
    // The standalone calibration extras file serves the same test-only purpose.
    if normalized.ends_with("/calibration_extras.rs") || normalized == "calibration_extras.rs" {
        return true;
    }
    false
}

/// The code before a trailing `//` comment, found outside string literals, so `let a = read(p); // slow path :(`
/// ends in `;` and `} // end match` is a closing brace.
///
/// Returns `text` up to the first `//` outside a string literal, trimmed at the end, or all of `text` when it has no such comment.
pub(crate) fn without_trailing_comment(text: &str) -> &str {
    let masked = crate::strip_rust_string_literals(text);
    masked
        .find("//")
        .map_or(text, |position| text[..position].trim_end())
}

/// Recognise Rust test infrastructure where panic and unwrap patterns are expected scaffolding.
///
/// Fixture inputs remain analysable because users rely on them to prove sensitive-data rules fire.
/// `display_path` is read with forward slashes, and a path under a `fixtures/` directory is never test infrastructure.
/// Returns true when the path is under a `tests/` or `benches/` directory or is a `tests.rs` file, and false otherwise.
pub(crate) fn path_is_test_infrastructure(display_path: &str) -> bool {
    let normalized = display_path.replace('\\', "/");
    // Fixture files are user-like scan inputs, not test harness code to silence.
    if normalized.contains("/fixtures/") || normalized.starts_with("fixtures/") {
        return false;
    }
    path_is_in_folder(&normalized, "tests")
        || path_is_in_folder(&normalized, "benches")
        || normalized.ends_with("/tests.rs")
        || normalized == "tests.rs"
}

/// Recognise source files that a compile-test harness such as `trybuild` or `ui_test` feeds to the compiler.
///
/// `display_path` is read with forward slashes. These files sit below `tests/`, in a folder harnesses use for their inputs.
/// Returns true for paths such as `tests/ui/lint.rs` or `tests/fail/missing.rs`, and false for a test program such as `tests/api.rs`.
pub(crate) fn path_is_compile_test_input(display_path: &str) -> bool {
    let normalized = display_path.replace('\\', "/");
    let mut folders = normalized.rsplit('/').skip(1);
    let holds_inputs = folders.any(|folder| {
        matches!(
            folder,
            "ui" | "pass" | "fail" | "run-pass" | "compile-fail" | "compile_fail"
        ) || folder.starts_with("ui-")
            || folder.ends_with("_ui")
    });
    // `any` stopped at the harness folder, so only the folders above it are left to search.
    holds_inputs && folders.any(|folder| folder == "tests")
}

/// Report whether any folder of a report path has the given name.
///
/// `path` uses forward slashes and `folder` is a bare folder name such as `tests`.
/// Returns true for a file at any depth below such a folder, and false when only the file itself has that name.
pub(crate) fn path_is_in_folder(path: &str, folder: &str) -> bool {
    path.rsplit('/').skip(1).any(|part| part == folder)
}

#[cfg(test)]
mod high_entropy_tests {
    use super::*;

    const CLASSIC_BASE64_SECRET: &str =
        concat!("mF9qL2sT8vX3pR6n", "Y0aB4cD7eG1hJ5k", "M9pQ2rS+T=");
    const BASE64URL_SECRET: &str = concat!("Az9qL2sT8vX3pR6n", "Y0aB4cD7eG1hJ5k", "M9pQ2rS");
    const JWT_PAYLOAD_SEGMENT: &str =
        concat!("eyJzdWIiOiIxMjM0", "NTY3ODkwIiwibmFt", "ZSI6IkpvaG4ifQ");
    const GITHUB_PAT_LIKE_SECRET: &str = concat!("ghp_Az9qL2sT8vX", "3pR6nY0aB4cD7eG", "1hJ5kM9");
    const REPO_SLUG: &str = concat!("Microsoft/Type", "Script-Website-", "Builder12");
    const STANDARD_BASE64_ALPHABET: &str = concat!(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "+/"
    );
    const URL_SAFE_BASE64_ALPHABET: &str = concat!(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "-_"
    );
    const MODEL_IDENTIFIER: &str = concat!("deepinfra/Qwen/", "Qwen3-235B-A22B-", "Instruct-2507");
    // These real model-name shapes previously produced error findings: bare and single-slash IDs plus lowercase size codes.
    const BARE_MODEL_NAME: &str = "Llama-4-Maverick-17B-128E-Instruct-FP8";
    const SINGLE_SLASH_MODEL: &str = "Qwen/Qwen3-Coder-480B-A35B-Instruct";
    const LOWERCASE_MODEL_ID: &str = "abacus/Qwen/qwen3-coder-480b-a35b-instruct";
    // An opaque API response id and a separated value hiding a long high-entropy run:
    // both must stay flagged so the broadened skip cannot mask a credential.
    const OPAQUE_RESPONSE_ID: &str = concat!("chatcmpl-Bk9Ye6Y0", "t9E7bC3DOMxCpW8eJkTKU");
    const SEPARATED_SECRET_BLOB: &str = concat!("key-Zx9Q2rS8vX3pR", "6nY0aB4cD7eG1hJ-end");

    #[test]
    fn high_entropy_structured_predicates_accept_only_inert_shapes() {
        assert!(is_structured_high_entropy_non_secret(REPO_SLUG));
        assert!(is_structured_high_entropy_non_secret(
            STANDARD_BASE64_ALPHABET
        ));
        assert!(is_structured_high_entropy_non_secret(
            URL_SAFE_BASE64_ALPHABET
        ));
        assert!(is_structured_high_entropy_non_secret(MODEL_IDENTIFIER));

        assert!(!is_structured_high_entropy_non_secret(
            CLASSIC_BASE64_SECRET
        ));
        assert!(!is_structured_high_entropy_non_secret(BASE64URL_SECRET));
        assert!(!is_structured_high_entropy_non_secret(
            GITHUB_PAT_LIKE_SECRET
        ));
    }

    #[test]
    fn high_entropy_skips_model_identifiers_without_masking_secrets() {
        // Model names and IDs are concatenated low-entropy tokens, not credentials.
        assert!(is_structured_high_entropy_non_secret(BARE_MODEL_NAME));
        assert!(is_structured_high_entropy_non_secret(SINGLE_SLASH_MODEL));
        assert!(is_structured_high_entropy_non_secret(LOWERCASE_MODEL_ID));

        // A two-segment opaque id and a slug hiding a long random run keep flagging.
        assert!(!is_structured_high_entropy_non_secret(OPAQUE_RESPONSE_ID));
        assert!(!is_structured_high_entropy_non_secret(
            SEPARATED_SECRET_BLOB
        ));
    }

    #[test]
    fn high_entropy_predicates_keep_jwt_segment_flaggable() {
        assert!(is_high_entropy(JWT_PAYLOAD_SEGMENT, 32, 4.2));
        assert!(!is_structured_high_entropy_non_secret(JWT_PAYLOAD_SEGMENT));
    }

    #[test]
    fn high_entropy_integrity_hashes_include_sha1() {
        assert!(is_integrity_hash(concat!(
            "sha1-",
            "3GuHKO69A8db",
            "+HYIftzVDpy1aZQ="
        )));
        assert!(is_integrity_hash(concat!(
            "sha512-",
            "j51egjPa7/i+HYI",
            "ftzVDpy1aZQ=="
        )));
    }

    #[test]
    fn high_entropy_allows_relative_hidden_paths_without_hiding_opaque_tails() {
        assert!(is_structured_high_entropy_non_secret(
            "./.goat-flow/plans/0.3.0-upgrades-at-the-elevator-door/scripts/prepare_floor1_art.py"
        ));
        assert!(is_structured_high_entropy_non_secret(
            "../.config/project-settings/floor1_art_manifest.json"
        ));
        assert!(is_structured_high_entropy_non_secret(
            "../../.hidden/scripts/prepare_floor1_art.py"
        ));

        assert!(!is_structured_high_entropy_non_secret(concat!(
            "./..goat-flow/plans/0.3.0-upgrades-",
            "at-the-elevator-door/scripts/",
            "prepare_floor1_art.py"
        )));
        assert!(!is_structured_high_entropy_non_secret(concat!(
            "../../../.goat-flow/plans/0.3.0-upgrades-",
            "at-the-elevator-door/scripts/",
            "prepare_floor1_art.py"
        )));
        assert!(!is_structured_high_entropy_non_secret(concat!(
            "./.goat-flow/plans/scripts/",
            "q7W9e2R4t6Y8u1I3o5P0",
            "a9S7d5F3g1H8j6K4l2Z0"
        )));
    }
}
