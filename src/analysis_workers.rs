//! Run the per-file part of a scan and collect the evidence needed to build the report.
//!
//! A Rust syntax tree stays on the thread that parsed it. Workers share the parent module declarations before running per-file rules.
//! That lets a directory scan establish which external modules are test-only before it decides whether to report findings in them.
//!
//! The calling thread collects owned results by file index so worker completion order cannot change the report.

use super::*;
use crate::analysis::{AnalysisCapabilities, ANALYSIS_STACK_BYTES};
use crate::inline_suppressions::{file_scopes, LintScope, ParsedLintScopes};
use crate::project::{project_index_part, read_and_parse_source, ProjectIndexPart};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

/// Most worker threads one scan starts, however many CPUs the machine has.
const MAX_ANALYSIS_WORKERS: usize = 8;

/// CPU count a test puts in place of the machine's, so one test can run a scan with one worker and with four.
/// Zero leaves the machine's count in use.
#[cfg(test)]
pub(crate) static TEST_CPU_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Estimate the parallelism available to this process for the worker policy.
///
/// Returns the count `std::thread::available_parallelism` reports, or 1 when it cannot be read.
fn available_cpus() -> usize {
    #[cfg(test)]
    {
        let forced = TEST_CPU_COUNT.load(Ordering::SeqCst);
        if forced != 0 {
            return forced;
        }
    }
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// Cap concurrency at eight workers and keep small scans from starting idle workers.
///
/// `file_count` is the number of selected files, and `cpus` is the number of CPUs the process may use.
/// Returns the worker count; 0 or 1 means the scan runs on the calling thread.
pub(crate) fn worker_count_for(file_count: usize, cpus: usize) -> usize {
    file_count.min(MAX_ANALYSIS_WORKERS).min(cpus)
}

/// Decide how many worker threads analyse a scan's files on this machine.
///
/// `file_count` is the number of selected files.
/// Returns `worker_count_for` the CPUs this process may use; 0 or 1 means the scan runs on the calling thread.
pub(crate) fn analysis_worker_count(file_count: usize) -> usize {
    worker_count_for(file_count, available_cpus())
}

/// What a two-phase job produces: each file's fact, each file's second-phase outcome (None where the first phase kept
/// nothing), and the result of the calling thread's own work.
pub(crate) type TwoPhaseOutput<Fact, Outcome, MainResult> =
    (Vec<Fact>, Vec<Option<Outcome>>, MainResult);

/// Run a two-phase job over `file_count` files and join what it produces by file index.
///
/// `first` runs once for each file index. It returns a value that stays on the thread that made it, or None when
/// the file needs no second phase, and a fact that can cross threads.
/// `between` runs on the calling thread once every fact is in. It returns what the second phase shares, and the work
/// the calling thread does while the second phase runs.
/// `second` runs once for each value `first` kept, on the thread that made the value.
///
/// With `workers` at 0 or 1, or when no worker thread can start, every step runs on the calling thread in file order.
/// Otherwise the threads that started take unclaimed files until none is left, then wait for `between`.
/// A panic in a worker is raised again on the calling thread when that worker is joined.
///
/// Returns the facts and outcomes in file order with the calling thread's result.
pub(crate) fn run_two_phases<Kept, Fact, Shared, Meanwhile, MainResult, Outcome>(
    file_count: usize,
    workers: usize,
    first: impl Fn(usize) -> (Option<Kept>, Fact) + Sync,
    between: impl FnOnce(&mut Vec<Fact>) -> (Shared, Meanwhile),
    second: impl Fn(Kept, &Shared) -> Outcome + Sync,
) -> TwoPhaseOutput<Fact, Outcome, MainResult>
where
    Fact: Send,
    Shared: Send + Sync,
    Meanwhile: FnOnce() -> MainResult,
    Outcome: Send,
{
    if workers <= 1 {
        return run_on_this_thread(file_count, &first, between, &second);
    }
    let next_file = AtomicUsize::new(0);
    let job = WorkerJob {
        file_count,
        next_file: &next_file,
        first: &first,
        second: &second,
    };
    std::thread::scope(|scope| {
        let (fact_sender, fact_receiver) = mpsc::channel();
        let started: Vec<_> = (0..workers)
            .filter_map(|number| start_worker(scope, number, &job, fact_sender.clone()))
            .collect();
        // Only worker-owned senders should keep the first phase open.
        drop(fact_sender);
        if started.is_empty() {
            // The OS can refuse to start a thread. With no workers available, the caller can still run the scan.
            return run_on_this_thread(file_count, &first, between, &second);
        }
        // A missing fact means a worker panicked, so the second phase is not started and joining raises the panic.
        let mut facts = receive_facts(fact_receiver, file_count);
        let main_result = facts.as_mut().map(|facts| {
            let (shared, caller_work) = between(facts);
            let shared = Arc::new(shared);
            for worker in &started {
                // A worker that panicked has dropped its receiver, and joining it raises the panic.
                let _ = worker.second_phase_sender.send(Arc::clone(&shared));
            }
            caller_work()
        });
        let outcomes = join_workers(started, file_count);
        let (facts, main_result) = facts
            .zip(main_result)
            .expect("a file without a fact belongs to a worker that panicked, and joining that worker raised the panic");
        (facts, outcomes, main_result)
    })
}

/// The steps of a two-phase job and the counter its workers take files from.
struct WorkerJob<'env, First, Second> {
    file_count: usize,
    next_file: &'env AtomicUsize,
    first: &'env First,
    second: &'env Second,
}

/// The caller's handle on a worker and its second-phase input.
///
/// Sending the shared input releases the worker to analyse the files it parsed.
/// Closing the channel early releases it to exit, so the caller can join it after a failed first phase.
struct StartedWorker<'scope, Shared, Outcome> {
    second_phase_sender: mpsc::Sender<Arc<Shared>>,
    handle: std::thread::ScopedJoinHandle<'scope, Vec<(usize, Outcome)>>,
}

/// Start one worker thread with the analysis stack.
///
/// `scope` owns the thread, `number` names it, `job` holds the steps, and `fact_sender` carries each file's fact back.
/// Returns the started worker, or None when the system refuses to start the thread; the other workers then take its files.
fn start_worker<'scope, 'env, Kept, Fact, Shared, Outcome, First, Second>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    number: usize,
    job: &'env WorkerJob<'env, First, Second>,
    fact_sender: mpsc::Sender<(usize, Fact)>,
) -> Option<StartedWorker<'scope, Shared, Outcome>>
where
    First: Fn(usize) -> (Option<Kept>, Fact) + Sync,
    Second: Fn(Kept, &Shared) -> Outcome + Sync,
    Fact: Send + 'scope,
    Shared: Send + Sync + 'scope,
    Outcome: Send + 'scope,
{
    let (second_phase_sender, start_receiver) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .name(format!("gruff-analysis-{number}"))
        .stack_size(ANALYSIS_STACK_BYTES)
        .spawn_scoped(scope, move || run_worker(job, fact_sender, start_receiver))
        .ok()?;
    Some(StartedWorker {
        second_phase_sender,
        handle,
    })
}

/// Run one worker: take files until none is left, report each file's fact, then wait for the start of the second phase.
///
/// `job` holds the steps and the shared file counter, `fact_sender` carries each fact to the calling thread, and
/// `start_receiver` brings what the second phase shares.
/// Returns second-phase outcomes by file index. An empty result can mean this worker kept no files or the caller abandoned the second phase.
fn run_worker<Kept, Fact, Shared, Outcome, First, Second>(
    job: &WorkerJob<'_, First, Second>,
    fact_sender: mpsc::Sender<(usize, Fact)>,
    start_receiver: mpsc::Receiver<Arc<Shared>>,
) -> Vec<(usize, Outcome)>
where
    First: Fn(usize) -> (Option<Kept>, Fact),
    Second: Fn(Kept, &Shared) -> Outcome,
{
    let mut kept = Vec::new();
    // Claim work from a shared counter so idle workers can keep reading while another worker handles a slow file.
    loop {
        let index = job.next_file.fetch_add(1, Ordering::Relaxed);
        if index >= job.file_count {
            break;
        }
        let (value, fact) = (job.first)(index);
        // The calling thread reads facts until every worker is done, so a failed send means it is unwinding.
        if fact_sender.send((index, fact)).is_err() {
            return Vec::new();
        }
        if let Some(value) = value {
            kept.push((index, value));
        }
    }
    // All fact senders must close before the caller can prepare the input for the second phase.
    drop(fact_sender);
    let Ok(shared) = start_receiver.recv() else {
        return Vec::new();
    };
    kept.into_iter()
        .map(|(index, value)| (index, (job.second)(value, &shared)))
        .collect()
}

/// Collect each file's fact from the workers until every worker has dropped its sender.
///
/// `receiver` gets each fact with its file index, and `file_count` is the number of files.
/// Returns the facts in file order, or None when a fact is missing because the worker that took the file panicked.
fn receive_facts<Fact>(
    receiver: mpsc::Receiver<(usize, Fact)>,
    file_count: usize,
) -> Option<Vec<Fact>> {
    let mut slots: Vec<Option<Fact>> = (0..file_count).map(|_| None).collect();
    for (index, fact) in receiver {
        slots[index] = Some(fact);
    }
    slots.into_iter().collect()
}

/// Join every worker and place each outcome at its file's index.
///
/// `started` holds the workers; dropping each start sender before the join releases a worker still waiting for its start.
/// `file_count` is the number of files.
/// Returns the outcomes in file order, None where no outcome was made; a worker's panic is raised again here.
fn join_workers<Shared, Outcome>(
    started: Vec<StartedWorker<'_, Shared, Outcome>>,
    file_count: usize,
) -> Vec<Option<Outcome>> {
    let mut outcomes: Vec<Option<Outcome>> = (0..file_count).map(|_| None).collect();
    for StartedWorker {
        second_phase_sender,
        handle,
    } in started
    {
        drop(second_phase_sender);
        let worker_outcomes = handle
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        for (index, outcome) in worker_outcomes {
            outcomes[index] = Some(outcome);
        }
    }
    outcomes
}

/// Run a two-phase job on the calling thread, in file order.
///
/// `file_count`, `first`, `between` and `second` are those of `run_two_phases`.
/// Without workers, the calling thread completes its own work before it runs the second phase.
/// Returns the facts and outcomes in file order with the calling thread's result.
fn run_on_this_thread<Kept, Fact, Shared, Meanwhile, MainResult, Outcome>(
    file_count: usize,
    first: &impl Fn(usize) -> (Option<Kept>, Fact),
    between: impl FnOnce(&mut Vec<Fact>) -> (Shared, Meanwhile),
    second: &impl Fn(Kept, &Shared) -> Outcome,
) -> TwoPhaseOutput<Fact, Outcome, MainResult>
where
    Meanwhile: FnOnce() -> MainResult,
{
    let mut kept = Vec::with_capacity(file_count);
    let mut facts = Vec::with_capacity(file_count);
    for index in 0..file_count {
        let (value, fact) = first(index);
        kept.push(value);
        facts.push(fact);
    }
    let (shared, caller_work) = between(&mut facts);
    let main_result = caller_work();
    let outcomes = kept
        .into_iter()
        .map(|value| value.map(|value| second(value, &shared)))
        .collect();
    (facts, outcomes, main_result)
}

/// Evidence retained after reading the requested sources.
///
/// Findings feed the report. Parsed function blocks let a baseline or changed-symbol scan tie a finding to its declaration.
/// Lint scopes let the suppression step read a Rust file's `allow` and `expect` attributes without parsing the file again.
/// The block map stays empty when a caller does not request it.
pub(crate) struct AnalysisArtifacts {
    pub(crate) findings: Vec<Finding>,
    pub(crate) function_blocks_by_file: BTreeMap<String, Vec<FunctionBlock>>,
    pub(crate) lint_scopes_by_file: ParsedLintScopes,
}

/// Evidence the caller needs before it can start the per-file rules.
///
/// A read failure accounts for the file without handing back a syntax tree.
/// A parsed file can contribute test-module ownership, index data and lint scopes without sharing its tree.
struct FileFacts {
    /// Why the file could not be read; every other field is then empty.
    read_diagnostic: Option<RunDiagnostic>,
    /// True for a Rust file that parsed into a syntax tree.
    has_rust_tree: bool,
    /// The sibling `tests.rs` this file declares and one flag per declaration, from `external_test_declarations`.
    external_tests: Option<(String, Vec<bool>)>,
    /// The file's share of the project index, when a project rule is enabled and the file has a syntax tree.
    index_part: Option<ProjectIndexPart>,
    /// The lint scopes of a Rust file read with Rust parsing on; empty when the file has no syntax tree.
    lint_scopes: Option<Vec<LintScope>>,
}

/// Results ready for the report after the per-file rules run.
///
/// Findings and diagnostics are attached in discovery order. Function blocks support baseline matching and changed-symbol filtering.
struct FileOutcome {
    findings: Vec<Finding>,
    function_blocks: Option<Vec<FunctionBlock>>,
    /// The file's parser diagnostics and its unknown-suppression warnings.
    diagnostics: Vec<RunDiagnostic>,
}

/// Analyse the selected sources and collect the evidence the report needs.
///
/// Project checks run under `project_root`. The selected sources and any unchanged parent modules come from `discovery`.
/// `config` sets the rules and scan budget. `coverage` tells us when missing source context could hide a production owner.
/// `retain_function_blocks` keeps parsed functions for the report, and `diagnostics` collects errors.
///
/// The calling thread runs project rules while the workers analyse files. Small scans and scans that cannot start a worker run serially.
/// Returns unsorted findings and lint scopes, plus function blocks by display path when `retain_function_blocks` is enabled.
pub(crate) fn analyse_discovered_sources_with_artifacts(
    project_root: &Path,
    discovery: &DiscoveryResult,
    config: &Config,
    mut coverage: ProjectCoverage,
    retain_function_blocks: bool,
    diagnostics: &mut Vec<RunDiagnostic>,
) -> AnalysisArtifacts {
    let files = &discovery.files;
    let capabilities = AnalysisCapabilities::from_config(config);
    let (facts, outcomes, (project_findings, diagnostics)) = run_two_phases(
        files.len(),
        analysis_worker_count(files.len()),
        |index| read_file_facts(&files[index], config, capabilities),
        |facts: &mut Vec<FileFacts>| {
            diagnostics.extend(facts.iter().filter_map(|fact| fact.read_diagnostic.clone()));
            mark_unparsed_rust_files(files, facts, &mut coverage);
            let external_tests =
                source_proven_external_test_modules(discovery, facts, &coverage, config);
            let parts: Vec<ProjectIndexPart> = facts
                .iter_mut()
                .filter_map(|fact| fact.index_part.take())
                .collect();
            (external_tests, move || {
                // Skip building project-wide graphs when the caller selected only single-file rules.
                let findings = if capabilities.project_context {
                    let context = build_project_context(project_root, parts, coverage);
                    diagnostics.extend(context.diagnostics.iter().cloned());
                    analyse_project(&context, config, diagnostics)
                } else {
                    Vec::new()
                };
                (findings, diagnostics)
            })
        },
        // Only the selected files receive rule runs. Parent context contributes no findings or file count.
        |parsed: ParsedSource, external_tests: &BTreeSet<String>| {
            analyse_parsed_file(&parsed, external_tests, config, retain_function_blocks)
        },
    );
    let mut artifacts = AnalysisArtifacts {
        findings: project_findings,
        function_blocks_by_file: BTreeMap::new(),
        lint_scopes_by_file: ParsedLintScopes::new(),
    };
    for ((file, fact), outcome) in files.iter().zip(facts).zip(outcomes) {
        artifacts.add_file(file, fact, outcome, diagnostics);
    }
    artifacts
}

impl AnalysisArtifacts {
    /// Add one file's lint scopes, function blocks, findings and diagnostics, in the order the files were selected.
    ///
    /// `file` names the file, `fact` holds its lint scopes, and `outcome` holds what its rules found; a file that could not be
    /// read has no outcome. `diagnostics` is the run's diagnostic list and gains the file's diagnostics.
    /// Returns unit.
    fn add_file(
        &mut self,
        file: &SourceFile,
        fact: FileFacts,
        outcome: Option<FileOutcome>,
        diagnostics: &mut Vec<RunDiagnostic>,
    ) {
        if let Some(scopes) = fact.lint_scopes {
            self.lint_scopes_by_file
                .insert(file.display_path.clone(), scopes);
        }
        let Some(outcome) = outcome else {
            return;
        };
        // Keep parsed function spans when baselines or changed-symbol filters need declaration matching.
        if let Some(blocks) = outcome.function_blocks {
            self.function_blocks_by_file
                .insert(file.display_path.clone(), blocks);
        }
        self.findings.extend(outcome.findings);
        diagnostics.extend(outcome.diagnostics);
    }
}

/// Read and parse one file, and gather what the rest of the scan needs from it before any rule runs.
///
/// `file` is the source to read, `config` supplies the deep-scan budget, and `capabilities` says whether Rust is parsed and
/// whether a project rule needs the file's share of the project index.
/// Returns the parsed source, which stays on this thread, and the file's facts; a file that cannot be read has no parsed
/// source and only its read diagnostic.
fn read_file_facts(
    file: &SourceFile,
    config: &Config,
    capabilities: AnalysisCapabilities,
) -> (Option<ParsedSource>, FileFacts) {
    let parsed =
        match read_and_parse_source(file, capabilities.parse_rust, &config.deep_scan_budget) {
            Ok(parsed) => parsed,
            Err(diagnostic) => {
                let facts = FileFacts {
                    read_diagnostic: Some(diagnostic),
                    has_rust_tree: false,
                    external_tests: None,
                    index_part: None,
                    lint_scopes: None,
                };
                return (None, facts);
            }
        };
    let facts = FileFacts {
        read_diagnostic: None,
        has_rust_tree: parsed.file.is_rust && parsed.rust_ast.is_some(),
        external_tests: external_test_declarations(&parsed),
        index_part: capabilities
            .project_context
            .then(|| project_index_part(&parsed))
            .flatten(),
        // The suppression step parses a Rust file itself when the analysis did not, so only a parsing run names the file.
        lint_scopes: (parsed.file.is_rust && capabilities.parse_rust).then(|| {
            parsed
                .rust_ast
                .as_ref()
                .map(file_scopes)
                .unwrap_or_default()
        }),
    };
    (Some(parsed), facts)
}

/// Run the per-file rules on one parsed file and collect its diagnostics.
///
/// `parsed` is the selected file. Membership in `external_tests` exempts it from production unwrap warnings.
/// `config` selects the rules, and `retain_function_blocks` keeps the parsed functions for the report.
/// Returns the file's findings, its function blocks when kept or needed by a rule, and its parser and suppression diagnostics.
fn analyse_parsed_file(
    parsed: &ParsedSource,
    external_tests: &BTreeSet<String>,
    config: &Config,
    retain_function_blocks: bool,
) -> FileOutcome {
    let unit = parsed.as_source_unit(external_tests.contains(&parsed.file.display_path));
    let artifacts = crate::analyse_source_with_artifacts(&unit, config, retain_function_blocks);
    let mut diagnostics = Vec::new();
    append_source_diagnostics(parsed, config, &mut diagnostics);
    FileOutcome {
        findings: artifacts.findings,
        function_blocks: artifacts.function_blocks,
        diagnostics,
    }
}

/// Add one parsed file's parser diagnostics and, for a Rust file, a warning per unknown rule ID in its gruff directive comments.
///
/// `parsed` supplies the source, its display path and its parser diagnostics; `config` supplies the custom rule IDs that count as known.
/// `diagnostics` is the file's diagnostic list and gains the new entries.
/// Returns unit.
fn append_source_diagnostics(
    parsed: &ParsedSource,
    config: &Config,
    diagnostics: &mut Vec<RunDiagnostic>,
) {
    diagnostics.extend(parsed.diagnostics.iter().cloned());
    if parsed.file.is_rust {
        diagnostics.extend(crate::inline_suppressions::unknown_gruff_suppressions(
            &parsed.source,
            &parsed.file.display_path,
            config,
        ));
    }
}

/// Mark the coverage incomplete when a selected Rust file was unreadable, did not parse, or was bounded by the budget.
///
/// `files` are the selected sources and `facts` holds what the first phase read from each, in the same order.
/// `coverage` gains `parse_incomplete` when one of its selected Rust files has no syntax tree.
/// Returns unit.
fn mark_unparsed_rust_files(
    files: &[SourceFile],
    facts: &[FileFacts],
    coverage: &mut ProjectCoverage,
) {
    let parsed_rust_paths: BTreeSet<&str> = files
        .iter()
        .zip(facts)
        .filter(|(_, fact)| fact.has_rust_tree)
        .map(|(file, _)| file.display_path.as_str())
        .collect();
    coverage.parse_incomplete |= coverage
        .analysed_rust_files
        .iter()
        .any(|path| !parsed_rust_paths.contains(path.as_str()));
}

/// Read unchanged parents retained by `discovery` within the scan budget in `config`.
/// Returns declarations by child path. If a parent is unreadable, unparsed or explicitly named, None keeps unwrap warnings for the whole selection.
fn unchanged_parent_declarations(
    discovery: &DiscoveryResult,
    config: &Config,
) -> Option<BTreeMap<String, Vec<bool>>> {
    let mut owners: BTreeMap<String, Vec<bool>> = BTreeMap::new();
    for file in discovery.test_module_parents.iter().flatten() {
        let parent = read_and_parse_source(file, true, &config.deep_scan_budget).ok()?;
        if parent.rust_ast.is_none() || file.origin != SourceOrigin::Directory {
            return None;
        }
        if let Some((path, declarations)) = external_test_declarations(&parent) {
            owners.entry(path).or_default().extend(declarations);
        }
    }
    Some(owners)
}

/// Find external `tests.rs` modules whose parent compiles them only for tests.
/// Keep production warnings when discovery cannot prove the module owner.
///
/// `discovery` holds selected sources and their eligible parents. `facts` corresponds to the selected sources in order.
/// A partial `coverage` requires the retained owner context. `config` limits its read budget and enables the rule.
/// Returns the display paths of directory-scanned, parsed files that exactly one declaration claims, when that declaration is test-only.
fn source_proven_external_test_modules(
    discovery: &DiscoveryResult,
    facts: &[FileFacts],
    coverage: &ProjectCoverage,
    config: &Config,
) -> BTreeSet<String> {
    if !config.is_rule_enabled("waste.unwrap-expect")
        || coverage.parse_incomplete
        || (coverage.is_partial() && discovery.test_module_parents.is_none())
    {
        return BTreeSet::new();
    }
    let selected_rust_paths: BTreeSet<&str> = discovery
        .files
        .iter()
        .zip(facts)
        .filter(|(file, fact)| file.origin == SourceOrigin::Directory && fact.has_rust_tree)
        .map(|(file, _)| file.display_path.as_str())
        .collect();
    let Some(mut module_declarations) = unchanged_parent_declarations(discovery, config) else {
        return BTreeSet::new();
    };
    // A second parent can compile the same tests.rs in production. Count declarations from changed and unchanged parents together.
    for (child_path, declarations) in facts.iter().filter_map(|fact| fact.external_tests.as_ref()) {
        module_declarations
            .entry(child_path.clone())
            .or_default()
            .extend(declarations);
    }

    module_declarations
        .into_iter()
        .filter(|(path, declarations)| {
            selected_rust_paths.contains(path.as_str())
                && declarations.len() == 1
                && declarations[0]
        })
        .map(|(path, _)| path)
        .collect()
}

/// Collect out-of-line modules in `parent` that can load its sibling `tests.rs`.
/// Returns the sibling path and a test-only flag for each possible owner, or None without a parsed declaration.
/// Only a directory scan can establish test-only ownership. An explicit file can still reveal a production use.
fn external_test_declarations(parent: &ParsedSource) -> Option<(String, Vec<bool>)> {
    let ast = parent.rust_ast.as_ref()?;
    let parent_path = Path::new(&parent.file.display_path);
    // In production.rs a bare mod tests looks under production/, but a path attribute is relative to the source directory.
    let direct_parent = matches!(
        parent_path.file_name().and_then(|name| name.to_str()),
        Some("main.rs" | "lib.rs" | "mod.rs")
    );
    let mut declarations = Vec::new();
    // Only external declarations can assign this file; inline modules remain local to the parent.
    for item in &ast.items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        // An inline module does not make a separate `tests.rs` file test-only.
        if module.content.is_some() {
            continue;
        }
        if module
            .attrs
            .iter()
            .any(|attr| may_load_sibling_tests(&attr.meta))
        {
            declarations.push(false);
        } else if direct_parent
            && module.ident == "tests"
            && !module.attrs.iter().any(|attr| attr.path().is_ident("path"))
        {
            // A conditional attribute can leave the default module active in production. Count the owner even when its gate is uncertain.
            declarations.push(
                parent.file.origin == SourceOrigin::Directory
                    && has_cfg_test_attr(&module.attrs)
                    && !module
                        .attrs
                        .iter()
                        .any(|attr| attr.path().is_ident("cfg_attr")),
            );
        }
    }
    (!declarations.is_empty()).then(|| {
        let child = parent_path.with_file_name("tests.rs");
        (
            normalize_report_path(&child.to_string_lossy()),
            declarations,
        )
    })
}

/// Returns true when `meta` can redirect a module to the sibling `tests.rs`. An unknown path keeps the production warning.
fn may_load_sibling_tests(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::List(list) if list.path.is_ident("cfg_attr") => {
            let attributes = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            );
            // The first argument is the condition. Any following attribute could apply in a production build.
            attributes.map_or(true, |args| args.iter().skip(1).any(may_load_sibling_tests))
        }
        syn::Meta::NameValue(pair) if pair.path.is_ident("path") => {
            let syn::Expr::Lit(value) = &pair.value else {
                return true;
            };
            let syn::Lit::Str(path) = &value.lit else {
                return true;
            };
            let path = normalize_report_path(&path.value());
            path == "tests.rs"
                || (Path::new(&path).ends_with("tests.rs")
                    && !crate::diff::is_relative_scan_path(&path))
        }
        _ => meta.path().is_ident("path"),
    }
}
