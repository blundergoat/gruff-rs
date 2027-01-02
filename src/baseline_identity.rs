//! Identify findings across scans using the family contract in `contracts/core/finding-identity.v1.json`.
//!
//! Use this when generating or applying a baseline and when comparing hook scans. A blank line added above a function preserves its review.
//! Separate same-named declarations by ordinal and retain occurrence counts when no declaration identifies the finding.
//!
//! Use the message with measured values normalized for findings without a declaration, including custom rules with byte offsets.
//! Withhold identities for sensitive findings and ambiguous symbols so an unsafe match cannot hide either finding.

use super::*;

/// Token gruff-rs contributes to every identity, so the same rule on the same path never collides with another port's.
pub(crate) const TOOL_LANGUAGE: &str = "rs";

/// Joins a symbol to its declaration ordinal; a symbol carrying it could forge another symbol's ordinal.
const ORDINAL_SEPARATOR: char = '#';

/// What every measured value becomes in a subject, so a file that grew from 1010 to 1200 lines keeps its review.
const MEASURED_VALUE_PLACEHOLDER: char = '#';

/// One finding's durable name, plus the two facts matching needs alongside it.
///
/// `declaration_key` is equal for two findings on one declaration; two different keys under one identity are a
/// collision, which the run reports and never hides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FindingIdentity {
    pub(crate) identity: String,
    pub(crate) subject: String,
    pub(crate) declaration_key: String,
    /// How many ordinals the functions with this name take before any variable of that name; 0 when there are none.
    pub(crate) function_slots: usize,
    /// Whether a v3 baseline could have numbered this finding differently.
    pub(crate) has_moved_ordinal: bool,
}

/// Where one finding's declaration ranks among those with its name. The default is a finding that needs no rank.
#[derive(Clone, Copy, Default)]
struct SymbolRank {
    /// 1-based, or 0 for a finding with no eligible symbol.
    ordinal: usize,
    /// How many of the ranks belong to functions, which come before variables.
    function_slots: usize,
    /// Whether the v3 order could give another rank.
    has_moved: bool,
}

/// Report whether a finding clears the sensitive-data restriction on baseline identities; `has_separator_in_symbol` is checked separately.
///
/// A sensitive finding never does: it stays visible and blocking on every run until the user fixes it or
/// excludes it with a written reason under `sensitiveExclusions`.
///
/// Returns `false` when `finding` is in the sensitive-data pillar or its rule id starts with `sensitive-data.`, otherwise `true`.
pub(crate) fn is_baseline_eligible(finding: &Finding) -> bool {
    !matches!(finding.pillar, Pillar::SensitiveData)
        && !finding.rule_id.starts_with("sensitive-data.")
}

/// Replace every measured value in a message with `#`, per the identity amendment of 2026-09-05.
///
/// A file-level message such as "file has 1010 lines" becomes "file has # lines", so growing the file does not
/// re-key the finding; rewording it still does, because the message is the only stable name such a finding has.
///
/// Returns a copy of `message` in which each run of ASCII digits, with any single `.` or `,` between two runs, becomes one `#`.
pub(crate) fn normalise_measured_values(message: &str) -> String {
    let mut normalised = String::with_capacity(message.len());
    let mut inside_number = false;
    let mut characters = message.chars().peekable();

    while let Some(character) = characters.next() {
        if character.is_ascii_digit() {
            // A run of digits, and any single `.` or `,` joining two runs, is one measured value.
            if !inside_number {
                normalised.push(MEASURED_VALUE_PLACEHOLDER);
                inside_number = true;
            }
            continue;
        }
        if inside_number
            && (character == '.' || character == ',')
            && characters.peek().is_some_and(char::is_ascii_digit)
        {
            continue;
        }
        inside_number = false;
        normalised.push(character);
    }

    normalised
}

/// Build the identity subject: `symbol#ordinal` for a symbol-bearing finding, else the normalised message.
///
/// The ordinal keeps two same-named functions apart; without it, reviewing one silently baselines the other.
///
/// `finding` supplies the symbol without raw `r#` prefixes, or its message when it has no declaration name.
/// `ordinal` is the declaration's 1-based rank among same-named declarations in its file; it is unused for a message subject.
/// Returns the subject; an `Err` names a finding with neither symbol nor message, a symbol still containing `#`, or an `ordinal` below 1.
pub(crate) fn baseline_subject(finding: &Finding, ordinal: usize) -> Result<String, String> {
    // A custom rule's byte offset can move after an unrelated edit. Use the message if there is no declaration name.
    let Some(symbol) = named_symbol(finding) else {
        // A finding with neither a usable symbol nor a message cannot safely inherit a review.
        if finding.message.is_empty() {
            return Err(format!(
                "finding {} in {} names neither a symbol nor a message",
                finding.rule_id, finding.file_path
            ));
        }
        return Ok(normalise_measured_values(&finding.message));
    };

    let symbol = identity_symbol(symbol);
    // A symbol carrying the separator could pose as another symbol's ordinal, so it is refused rather than guessed at.
    if symbol.contains(ORDINAL_SEPARATOR) {
        return Err(format!(
            "finding {} in {} has symbol {symbol:?} containing {ORDINAL_SEPARATOR:?}",
            finding.rule_id, finding.file_path
        ));
    }
    // Defaulting a missing ordinal to 1 would merge namesakes back together, the collision the ordinal prevents.
    if ordinal < 1 {
        return Err(format!(
            "finding {} in {} has symbol {symbol:?} without a declaration ordinal",
            finding.rule_id, finding.file_path
        ));
    }

    Ok(format!("{symbol}{ORDINAL_SEPARATOR}{ordinal}"))
}

/// Spell a symbol the way its identity names it. A raw identifier names the same item as its plain form, so
/// `r#match` is `match` and `Parser::r#type` is `Parser::type`; left raw, its `#` would read as the ordinal
/// separator and the finding could not be baselined at all.
///
/// Returns `symbol` with a leading `r#` removed from each `::`-separated segment, every other character unchanged.
fn identity_symbol(symbol: &str) -> String {
    symbol
        .split("::")
        .map(|segment| segment.strip_prefix("r#").unwrap_or(segment))
        .collect::<Vec<_>>()
        .join("::")
}

/// Whether a finding's symbol, spelled the way its identity names it, still contains the ordinal separator.
///
/// A raw identifier does not, because its `r#` is stripped first; a manifest key such as `"bad#dep"` does.
///
/// Returns `false` when `finding` names no symbol or is not baseline-eligible, otherwise whether its identity spelling contains `#`.
fn has_separator_in_symbol(finding: &Finding) -> bool {
    named_symbol(finding).is_some_and(|symbol| identity_symbol(symbol).contains(ORDINAL_SEPARATOR))
}

/// Hash the ratified identity under an explicit tool language.
///
/// Conformance tests use it to reproduce the digests the family oracle pins for other ports, which is the only
/// proof the rule is one rule rather than five that happen to agree today.
///
/// `tool_language`, `rule_id`, `path` and `subject` are hashed with SHA-256 in that order, separated by single NUL bytes.
/// Returns the first 16 lowercase hex characters of the digest.
pub(crate) fn compute_identity_for(
    tool_language: &str,
    rule_id: &str,
    path: &str,
    subject: &str,
) -> String {
    let mut hasher = Sha256::new();
    for (index, field) in [tool_language, rule_id, path, subject].iter().enumerate() {
        if index > 0 {
            hasher.update(b"\0");
        }
        hasher.update(field.as_bytes());
    }
    crate::report_identity::lower_hex(&hasher.finalize())[..16].to_string()
}

/// Name every eligible finding in one run, ranking same-named declarations as it goes.
///
/// Use the same identity rules when a caller writes a baseline and when a later scan matches it.
/// Sensitive findings and symbols containing the separator stay visible without an identity. Other findings can still be compared.
///
/// `findings` are the run's findings, named in input order without the same-named inventory.
/// `declaration_position` maps a finding to its declaration's start position, used to rank namesakes and to key collision checks.
/// Returns one entry per finding in input order; any `baseline_subject` error, such as a finding with no symbol or message, is the `Err`.
pub(crate) fn finding_identities(
    findings: &[Finding],
    declaration_position: &dyn Fn(&Finding) -> usize,
) -> Result<Vec<Option<FindingIdentity>>, String> {
    finding_identities_with_inventory(findings, declaration_position, None)
}

/// Lists the start line of every parsed function in a finding's file that shares its symbol, with whether a trait declares it; see
/// [`same_named_lines_from_blocks`].
pub(crate) type SameNamedLines<'a> = &'a dyn Fn(&Finding) -> BTreeMap<usize, bool>;

/// Name every eligible finding like [`finding_identities`], also giving a slot to every same-named declaration
/// `same_named` lists, whether or not it has a finding this run.
///
/// Without the inventory a clean earlier declaration takes no slot, so the day it first warns it takes the later
/// declaration's ordinal and its stored review. A finding the analysis already named keeps that identity, so a
/// later consumer handed a filtered subset never re-ranks it.
///
/// `findings` are named in input order, and `declaration_position` maps each to its declaration's start position for ranking and collision keys.
/// `same_named` is optional; `None` ranks only declarations that carry a finding, as `finding_identities` does.
/// Returns one entry per finding in input order, `None` for a sensitive or separator-bearing finding; a `baseline_subject` failure is the `Err`.
pub(crate) fn finding_identities_with_inventory(
    findings: &[Finding],
    declaration_position: &dyn Fn(&Finding) -> usize,
    same_named: Option<SameNamedLines<'_>>,
) -> Result<Vec<Option<FindingIdentity>>, String> {
    let ranks = symbol_ranks(findings, declaration_position, same_named);
    let mut identities = Vec::with_capacity(findings.len());

    for (index, finding) in findings.iter().enumerate() {
        // A sensitive finding is skipped before any hashing, so no secret ever reaches a stored identity; a symbol
        // carrying the separator is skipped beside it, so one unnameable finding costs the run nothing else.
        if !is_baseline_eligible(finding) || has_separator_in_symbol(finding) {
            identities.push(None);
            continue;
        }
        if let (Some(identity), Some(subject)) =
            (&finding.baseline_identity, &finding.baseline_subject)
        {
            // Two findings carrying one stored subject sit on one declaration, so they share a key and are counted.
            let declaration_key = match named_symbol(finding) {
                Some(_) => format!("declaration:subject:{subject}"),
                None => "declaration:file".to_string(),
            };
            identities.push(Some(FindingIdentity {
                identity: identity.clone(),
                subject: subject.clone(),
                declaration_key,
                function_slots: finding.function_slots,
                has_moved_ordinal: finding.has_moved_ordinal,
            }));
            continue;
        }
        let rank = ranks[index];
        let subject = baseline_subject(finding, rank.ordinal)?;
        identities.push(Some(FindingIdentity {
            identity: compute_identity_for(
                TOOL_LANGUAGE,
                &finding.rule_id,
                &finding.file_path,
                &subject,
            ),
            subject,
            declaration_key: declaration_key(finding, declaration_position),
            function_slots: rank.function_slots,
            has_moved_ordinal: rank.has_moved,
        }));
    }

    Ok(identities)
}

/// Rank each symbol-bearing finding's declaration among same-named declarations in its file.
///
/// Two findings on one declaration share a position and therefore an ordinal; a second declaration of that name
/// takes the next one, which is what stops one review from covering both. Functions rank first, and anything else,
/// such as a variable, has a slot only while it has a finding, so fixing a variable never moves a reviewed function.
///
/// `findings` are grouped by file and identity-spelled symbol, then ranked by the position `declaration_position` gives each one.
/// `same_named`, when present, adds the start line of every parsed same-named declaration to the group, warned or not.
/// Returns one rank per finding in input order, with ordinal `0` for a finding with no eligible symbol.
fn symbol_ranks(
    findings: &[Finding],
    declaration_position: &dyn Fn(&Finding) -> usize,
    same_named: Option<SameNamedLines<'_>>,
) -> Vec<SymbolRank> {
    // Symbols are ranked by their identity spelling, so `r#match` and `match` count as one name.
    let mut positions_by_symbol: BTreeMap<(&str, String), BTreeSet<usize>> = BTreeMap::new();
    let mut functions_by_symbol: BTreeMap<(&str, String), BTreeMap<usize, bool>> = BTreeMap::new();
    for finding in findings {
        if let Some(symbol) = named_symbol(finding) {
            let key = (finding.file_path.as_str(), identity_symbol(symbol));
            // Every same-named function the parser saw takes a slot, whether or not it warned this run.
            let functions = functions_by_symbol
                .entry(key.clone())
                .or_insert_with(|| same_named.map_or_else(BTreeMap::new, |lines| lines(finding)));
            let positions = positions_by_symbol.entry(key).or_default();
            positions.insert(declaration_position(finding));
            // v3 gave a trait method a slot only while it had a finding.
            let plain = functions.iter().filter(|(_, in_trait)| !**in_trait);
            positions.extend(plain.map(|(line, _)| *line));
        }
    }

    findings
        .iter()
        .map(|finding| {
            // A symbol-less finding is named by its message, so it needs no ordinal and takes the sentinel zero.
            let Some(symbol) = named_symbol(finding) else {
                return SymbolRank::default();
            };
            let position = declaration_position(finding);
            let key = (finding.file_path.as_str(), identity_symbol(symbol));
            let (functions, positions) = (&functions_by_symbol[&key], &positions_by_symbol[&key]);
            let v3_rank = positions.range(..position).count();
            // The file does not say which trait methods warned when it was saved. One that did pushed up every later function of its name.
            let is_v3_unclear = functions.values().rev().skip(1).any(|in_trait| *in_trait);
            let rank = if functions.contains_key(&position) {
                functions.range(..position).count()
            } else {
                functions.len()
                    + positions
                        .range(..position)
                        .filter(|earlier| !functions.contains_key(earlier))
                        .count()
            };
            SymbolRank {
                ordinal: rank + 1,
                function_slots: functions.len(),
                has_moved: is_v3_unclear || rank != v3_rank,
            }
        })
        .collect()
}

/// Name the declaration a finding sits on, for collision detection only.
///
/// A file-level finding names no declaration at all, so every symbol-less occurrence shares one key and is matched
/// by count; keying them by message would report two measurements of one file as an unresolvable collision.
///
/// `finding` decides whether a declaration is named, and `declaration_position` gives the position a symbol-bearing key is built from.
/// Returns `declaration:` followed by that position, or `declaration:file` when `finding` names no symbol.
fn declaration_key(finding: &Finding, declaration_position: &dyn Fn(&Finding) -> usize) -> String {
    match named_symbol(finding) {
        Some(_) => format!("declaration:{}", declaration_position(finding)),
        None => "declaration:file".to_string(),
    }
}

/// Read the semantic symbol of a finding. A custom rule's byte offset identifies a location without naming a declaration.
///
/// Returns the non-empty symbol of `finding`, or `None` when it has none, has an empty one, or is not baseline-eligible.
fn named_symbol(finding: &Finding) -> Option<&str> {
    if !is_baseline_eligible(finding) {
        return None;
    }
    finding
        .symbol
        .as_deref()
        .filter(|symbol| !symbol.is_empty() && !symbol.starts_with("byte:"))
}

/// Build the resolver that maps a finding to the line its declaration begins on, from this run's parsed functions.
///
/// The ordinal then counts declarations rather than lines: inserting code above a function moves its line and not
/// its ordinal, which is the whole point of a line-free identity.
///
/// `blocks_by_file` maps a finding's file path to its parsed function blocks, whose own names are matched against the last `::` segment of the symbol.
/// `files` names the files whose findings will be asked about; the other files are left out of the index.
/// Returns a resolver giving the start line of the matching block containing the finding's line, else the finding's line, defaulting to 1.
pub(crate) fn declaration_position_from_blocks<'a>(
    blocks_by_file: &'a BTreeMap<String, Vec<FunctionBlock>>,
    files: BTreeSet<&'a str>,
) -> impl Fn(&Finding) -> usize + 'a {
    // Every finding asks once or more, so a file with thousands of functions is not searched each time.
    // A run without a baseline asks nothing, so the index waits for the first question.
    let index = std::cell::OnceCell::new();
    let build = move || {
        let mut by_name: BTreeMap<(&str, &str), Vec<&FunctionBlock>> = BTreeMap::new();
        for (path, blocks) in files
            .iter()
            .filter_map(|file| blocks_by_file.get_key_value(*file))
        {
            for block in blocks {
                by_name
                    .entry((path, short_name(block)))
                    .or_default()
                    .push(block);
            }
        }
        by_name
    };
    move |finding: &Finding| {
        let line = finding.line.unwrap_or(1).max(1);
        let Some(symbol) = finding
            .symbol
            .as_deref()
            .filter(|symbol| !symbol.is_empty())
        else {
            return line;
        };
        let wanted = symbol.rsplit("::").next().unwrap_or(symbol);
        index
            .get_or_init(&build)
            .get(&(finding.file_path.as_str(), wanted))
            .and_then(|blocks| {
                blocks.iter().find(|block| {
                    block.start_line <= line
                        && line <= block.start_line + block.line_count.saturating_sub(1)
                })
            })
            .map_or(line, |block| block.start_line)
    }
}

/// Return the plain name of `block`. Only the block of a trait method also carries its trait, as in `Store::get`.
fn short_name(block: &FunctionBlock) -> &str {
    block.name.rsplit("::").next().unwrap_or(&block.name)
}

/// Build the inventory that lists, for a finding, the start line of every parsed function in its file that shares
/// its symbol, and whether a trait declares that function.
///
/// A qualified symbol such as `Widget::process` returns nothing: the block of an impl method carries only the short name, so counting
/// every `process` in the file would merge two types' methods into one sequence. A raw identifier matches its plain name.
///
/// `blocks_by_file` maps a finding's file path to its parsed function blocks.
/// Returns a closure yielding an empty map for an ineligible, symbol-less or qualified finding, or one whose file has no blocks.
pub(crate) fn same_named_lines_from_blocks(
    blocks_by_file: &BTreeMap<String, Vec<FunctionBlock>>,
) -> impl Fn(&Finding) -> BTreeMap<usize, bool> + '_ {
    move |finding: &Finding| {
        let Some(symbol) = named_symbol(finding) else {
            return BTreeMap::new();
        };
        if symbol.contains("::") {
            return BTreeMap::new();
        }
        let wanted = identity_symbol(symbol);
        blocks_by_file
            .get(&finding.file_path)
            .map(|blocks| {
                blocks
                    .iter()
                    .filter(|block| {
                        let name = short_name(block);
                        name.strip_prefix("r#").unwrap_or(name) == wanted
                    })
                    .map(|block| (block.start_line, block.name.contains("::")))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Rank a symbol on its own line when no parsed functions are available, as a direct API call has.
///
/// Returns the line of `finding`, or 1 when it has no line or its line is 0.
pub(crate) fn declaration_position_by_line(finding: &Finding) -> usize {
    finding.line.unwrap_or(1).max(1)
}

/// Report whether `after` shows the function in `before`, its lower-band match in the prior version, growing into the upper band.
///
/// Functions that share a name pair up in file order, so the pair counts only when both versions hold as many of them.
/// Returns true only for a named function with a measured increase under the same limit.
pub(crate) fn is_size_growth(before: &Finding, after: &Finding) -> bool {
    let (old, new) = (&before.metadata, &after.metadata);
    after.rule_id == "size.function-length"
        && after.symbol.is_some()
        && after.namesake_place.is_some()
        && after.namesake_place == before.namesake_place
        && new["limitBand"] == "upper"
        && old["unit"] == "lines"
        && new["unit"] == "lines"
        && old["threshold"].as_u64().is_some()
        && old["threshold"] == new["threshold"]
        && matches!((old["measured"].as_u64(), new["measured"].as_u64()), (Some(was), Some(is)) if was < is)
}
