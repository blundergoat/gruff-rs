//! The TLS detector turns a narrow Rust source shape into a security finding.
//! Operators reach it through normal project analysis when a local call exposes a reviewable
//! certificate or hostname bypass, while bounded source evidence keeps the report deterministic.

use super::*;

/// Flag calls that switch certificate or host name checks off, with a literal argument or through a local bound to `true`.
/// The names come from reqwest, native-tls, attohttpc, lettre, ureq, schannel and openssl.
///
/// `source` is the file text, scanned line by line with string literals and comments masked, and `file` is the file each finding names.
/// Per line, only the first non-`mut` `let` of a lowercase name updates the tracked set: `true` adds it, any other value removes it.
/// Each function-start line clears the set, and each matching line appends one `security.tls-verification-disabled` finding to `findings`.
/// Other checks are called `disable_verification` too, so that name counts only in a file whose code mentions TLS.
/// Returns unit.
pub(crate) fn analyse_tls_verification_disabled(
    file: &SourceFile,
    source: &str,
    findings: &mut Vec<Finding>,
) {
    // No other call can report, so a file without one needs no line-by-line read.
    if !TLS_CALLS.iter().any(|call| source.contains(call)) {
        return;
    }
    let searchable = strip_rust_comments_after_string_mask(&strip_rust_string_literals(source));
    let is_about_tls = searchable.contains("Tls") || searchable.contains("tls");
    // `let x = true;` bindings are tracked only within the function currently being
    // scanned: a new `fn` clears the set, and a binding counts only once it has
    // appeared above the sink. This stops a `true` binding in one function from
    // flagging a same-named parameter or shadowed binding in another (false positive).
    let mut true_bindings: BTreeSet<String> = BTreeSet::new();
    for (line_index, line) in searchable.lines().enumerate() {
        if is_function_start_line(line) {
            true_bindings.clear();
        }
        // Track which locals are currently bound to `true`. A later `let name = false;`
        // (or any non-`true` rebinding) clears it, so a shadowed binding no longer
        // looks like an explicit bypass at the sink.
        if let Some((name, is_true)) = boolean_let_binding(line) {
            if is_true {
                true_bindings.insert(name);
            } else {
                true_bindings.remove(&name);
            }
        }
        if disables_tls_checks(line, &true_bindings, is_about_tls) {
            findings.push(tls_verification_disabled_finding(file, line_index + 1));
        }
    }
}

/// Build the warning for an explicit TLS verification bypass.
///
/// `file` is the scanned file, and `line` is the one-based line of the bypass call.
/// Returns a high-confidence `security.tls-verification-disabled` warning with removal advice.
fn tls_verification_disabled_finding(file: &SourceFile, line: usize) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: "security.tls-verification-disabled".to_string(),
        message: "TLS certificate or hostname verification is explicitly disabled.".to_string(),
        file_path: file.display_path.clone(),
        line: Some(line),
        severity: Severity::Warning,
        pillar: Pillar::Security,
        confidence: Confidence::High,
        symbol: None,
        remediation: Some(
            "Remove the TLS verification bypass or gate it behind non-production test code."
                .to_string(),
        ),
        metadata: json!({}),
    })
}

/// A line that opens a function body (`fn name`), used to scope `true` bindings to
/// a single function so they cannot leak into a later, unrelated function.
///
/// `line` is one source line.
/// Returns true when `line` contains the word `fn`, whitespace, and an ASCII letter or underscore, and false otherwise.
fn is_function_start_line(line: &str) -> bool {
    static FUNCTION_START_REGEX: OnceLock<Regex> = OnceLock::new();
    static_regex(&FUNCTION_START_REGEX, r"\bfn\s+[A-Za-z_]").is_match(line)
}

/// A `let name = <value>;` binding on this line: returns `(name, value_is_true)`.
/// Used to insert `true` bindings and to clear them when the same name is rebound
/// to a non-`true` value within the function.
fn boolean_let_binding(line: &str) -> Option<(String, bool)> {
    static LET_BINDING_REGEX: OnceLock<Regex> = OnceLock::new();
    let regex = static_regex(
        &LET_BINDING_REGEX,
        r"\blet\s+(?P<name>[a-z_][a-z0-9_]*)\s*(?::[^=]+)?=\s*(?P<value>[^;]+);",
    );
    let captures = regex.captures(line)?;
    let name = captures.name("name")?.as_str().to_string();
    let value = captures.name("value")?.as_str().trim();
    Some((name, value == "true"))
}

// Every call in the two expressions below contains one of these literals.
const TLS_CALLS: [&str; 3] = ["accept_invalid_", "disable_verification", "verify_hostname"];

/// Detect a call on this line that switches a TLS certificate or host name check off.
///
/// `line` is one masked source line, and `true_bindings` holds the names the caller recorded as bound to `true`, including on this line.
/// `is_about_tls` says whether the file mentions TLS, which only a call named `disable_verification` needs.
/// Returns true for an accept-invalid call that gets `true` or one of those names, and for a host name check set to `false`.
fn disables_tls_checks(line: &str, true_bindings: &BTreeSet<String>, is_about_tls: bool) -> bool {
    static ACCEPT_INVALID_REGEX: OnceLock<Regex> = OnceLock::new();
    static HOSTNAME_CHECK_OFF_REGEX: OnceLock<Regex> = OnceLock::new();
    let accept_invalid = static_regex(
        &ACCEPT_INVALID_REGEX,
        r"\.(?:(?:(?:tls_)?danger(?:ous)?_)?accept_invalid_(?:certs|hostnames)|disable_verification)\s*\(\s*(?P<arg>[a-z_][a-z0-9_]*)\s*\)",
    );
    accept_invalid
        .captures_iter(line)
        .filter(|call| is_about_tls || !call[0].starts_with(".disable_verification"))
        .any(|call| &call["arg"] == "true" || true_bindings.contains(&call["arg"]))
        || static_regex(
            &HOSTNAME_CHECK_OFF_REGEX,
            r"\.(?:set_)?verify_hostname\s*\(\s*false\s*\)",
        )
        .is_match(line)
}
