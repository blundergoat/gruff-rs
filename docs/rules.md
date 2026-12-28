# Rules

`gruff-rs` focuses on deterministic, explainable static checks that work from source text plus a shared `syn` AST for Rust files. Findings are calibrated as advisory, warning, or error: likely secrets and higher-risk complexity, security, maintainability, size, and test-quality findings are warnings, and `size.file-length` is the one default error, reported at that severity from one and a half times its limit. Advisory means enforceable low-severity signal, not optional advice; default-on advisory rules must still be precise enough for 100% compliance projects. Thresholded rubrics use one numeric threshold paired with one severity; non-threshold rules may also accept a fixed severity override. Rules do not escalate through warning/error ranges.

## Reviewed Exception Guidance

The native rule catalogue is the single source for reviewed false-positive guidance. `gruff-rs list-rules --no-config --format json` includes `falsePositiveShapes` only when a rule has reviewed shapes, while `gruff-rs list-rules <rule-id> --no-config` renders the same shapes and mitigations for a focused review. Every medium- and low-confidence built-in rule carries at least one shape; this document does not duplicate those per-rule records.

## Pillars

| Pillar | Current scope |
| --- | --- |
| Size | File length, function length, and parameter-count thresholds. Function length counts the declaration through the closing brace, excluding attached rustdoc and attributes. File-length stays default-on for Rust source over 1000 substantive lines and reads Rust source only: JSON, YAML, TOML and other text files are data, not logic. Declarative rule-definition tables and calibration case tables are skipped because those surfaces are governed by different review contracts. Function length, parameter count and the complexity rules also measure trait methods that carry a default body and closures with a block body assigned to `const` items, such as `const AREA: fn() -> u32 = || { ... };`, named after the item. |
| Complexity | Cyclomatic complexity (off by default since 0.6.0), cognitive complexity, and nesting depth, counted on the `syn` syntax tree. Cognitive complexity charges no nesting penalty for an early-exit guard and keeps a match arm's body at the match's level. An `if` and each `else if` count once, a `match` counts once however many arms it has, each loop counts once, and each `&&` or `||` counts once, except that cognitive complexity counts an unbroken run such as `a && b && c` once; `?`, closure bars and struct-literal braces add nothing. Nesting depth counts control-flow bodies, not every brace. |
| Dead code | Private functions with no same-file call sites, plus project-level private function, type, trait, const, static, struct, enum, and type-alias candidates whose names are not referenced elsewhere in discovered Rust sources when the run covers every discoverable Rust source under the selected project root. Partial scans suppress project-level candidates. A diff that narrows Rust coverage emits a notice only for incomplete parsing or a private candidate. `hook --diff` omits the notice. |
| Maintainability | Unwrap/expect, opt-in clone candidates, production panic/placeholder hazards, narrow async/concurrency hazards, and repeated regex compilation inside loops. |
| Naming | Cryptic two-character variables (including fn parameters, closure parameters, and destructured bindings), placeholder identifiers, and `let X = X(...)` shadows of same-file free functions. Single-letter bindings are allowed because they are common in small closures and parser/math code. Common AWS/cloud abbreviations are accepted in AWS-context files where the abbreviation is part of the domain model. The placeholder-identifier rule accepts project-specific names via its `extraPlaceholders` string-array option. |
| Documentation | Public Rust API documentation, root README presence, package metadata presence, comments whose payload looks like disabled Rust code, weak `SAFETY:` rationales near unsafe blocks, externally public `Result`-returning functions missing an error contract, public panic-capable functions missing a panic contract, public `unsafe fn` items missing a `# Safety` section, and public functions whose rustdoc fails to describe parameters or return values. With the default `everyCallable: true`, `docs.missing-public-doc`, `docs.missing-param-doc`, and `docs.missing-return-doc` also check private and crate-visible functions. The function checks cover the methods that a trait declares, with or without a default body. Function checks accept attached outer `///`, `/** */` and literal `#[doc = "…"]` attributes. They stay silent for a function whose rustdoc comes from a macro such as `#[doc = include_str!("guide.md")]`, because Gruff cannot read that text. Public functions with an adjacent ordinary `//` comment receive conversion advice. `Result<T, Infallible>` and `Result<T, !>` need no error section, and a function without rustdoc is left to `docs.missing-public-doc`. An unbroken block of disabled code reports once, and code that a comment introduces as an example does not report. A call or macro on one line, such as `// dbg!(&value);`, counts as disabled code. Runtime `assert!`, `assert_eq!`, `assert_ne!`, `unwrap_err` and `expect_err` also require panic documentation. `# Errors`, `# Panics`, and `# Returns` headings are accepted, but concise contract prose is enough when it conveys the same behaviour. |
| Modernisation | Three `manual-*` idiom rules covering `iter().any(|x| x == y)` (use `contains`), `if s.starts_with(p) { &s[p.len()..] }` (use `strip_prefix`), and `match opt { Some(v) => v, None => Default::default() }` (use `unwrap_or_default`); and `question-mark-candidate` covering manual `match`/`if let Err` Result-propagation shapes that should use `?`. |
| Security | Process commands that run a shell or a program or arguments a caller chose, explicit TLS verification bypasses, weak cryptographic primitive review signals, non-cryptographic RNG use inside secret-like generation functions, unsafe blocks without a `SAFETY:` rationale beside them or above their statement, SSRF candidates, template and XXE candidates plus deserialization checks, hardcoded `0.0.0.0`/`[::]` listener binds in executable Rust, MAC and secret digests compared without constant time, JWT claims read without signature verification, requests sent to remote `http://` hosts, local-only dependency posture checks for git sources, unpinned git revisions, wildcard requirements, and duplicate lockfile versions, plus GitHub Actions workflow and explicit composite-action metadata checks described below. |
| Sensitive data | Common API keys, AWS keys, JWT-looking tokens, HTTP(S) URLs with embedded credentials, private-key blocks, GCP service-account keys, PHI-like identifiers, and high-entropy string literals. The high-entropy rule skips package integrity prefixes, base64 alphabet tables, separator-bearing word slugs, and model/provider identifiers, but still reports zero-separator mixed-case identifiers and unknown digest/signature fields; only a `sensitiveExclusions` entry suppresses them. The common API-key pattern includes provider-prefixed tokens such as GitHub, GitLab, npm, Slack, Stripe, SendGrid, Hugging Face, Linear, Discord webhooks, Google, Anthropic-style, and common cloud connection strings. A separate `pii-test-fixture` rule flags realistic emails, SSN-shaped strings, and US phone numbers in committed fixture or sample files (skips obvious placeholders such as `@example.com`, 555-prefix phones, 000-prefix SSNs). |
| Test quality | Duplicate test bodies, unwrap/expect that hides setup or fixture failures, ignored tests without a reason in the attribute or a comment beside it, long test bodies, trivial assertions, and `#[should_panic]` attributes without an `expected = "..."` clause. |
| Design | Project-level module fan-out, large-module, and public API surface checks. |

`docs.missing-panics-section` ignores a nested function or a closure assigned directly with `let` when its enclosing block never refers to it.
A call, a callback argument or another reference keeps its panic in scope because the code may run.
Gruff also follows calls between visible `macro_rules!` definitions in the same file to check whether a macro invokes the local function.
Reading a field such as `config.check` does not call a local function named `check`.

`docs.missing-return-doc` accepts a `&self` getter summary that starts with its value noun followed by `of`, such as `Direction of the search` on `direction`.
A conversion summary such as `Converts an i128 to a Number` also counts when `Number` is the parsed direct return type or the value inside `Option<Number>`.
Action prose without a return value, an unmatched destination, a complex return type, or a boolean result without its meaning still needs return prose.

With the default `everyCallable: true`, a function returning unit needs a description even when its signature omits `-> ()`. Say it returns unit and explain what it does. A diverging function should say that it never returns and explain why. The rule reads the parsed signature, so a return arrow in a string cannot change the kind of return it asks about. With `everyCallable: false`, the check covers public value-returning functions outside test code and skips `Result` returns.

**What a unit result promises.** For `Result<(), E>`, explain what has finished when the caller gets `Ok(())`. In the `save_text` example, the caller can distinguish a completed write from an error.

```rust
/// Returns `Ok(())` once `text` has been written to `out.txt`.
///
/// # Errors
///
/// Fails when the file cannot be written.
pub fn save_text(text: &str) -> Result<(), std::io::Error> {
    std::fs::write("out.txt", text)
}
```

For `Result<T, E>`, say what the caller receives in `Ok` and explain any meaningful empty value. Keep error conditions, panics and caller safety requirements separate. Plain prose can describe a result or name each input and its role. Keep a concise getter summary when it already identifies the value.

When the order of operations matters, keep the explanation beside the code. In `Shadowed::with_items`, a local module alias can affect a grouped macro import even when the alias appears later. The comment before the loop explains why the method collects the names first.

**Two bands for size and complexity.** Every `size.*` and `complexity.*` finding reports in one of two bands, the same in every gruff port. Under one and a half times its limit, the finding is an advisory notice whatever the configured severity, carries `limitBand: "lower"`, and advises not to add to the unit. At one and a half times the limit or more, it keeps its severity, carries `limitBand: "upper"`, and advises splitting the unit, or for a complexity rule simplifying the execution path. The message is the same in both bands, so a finding keeps its identity when its unit crosses the boundary. The inline test-module `size.file-length` finding carries no band; its `testModule` key names the module instead.

## Rule Selection

A rule is added only when clear fixture coverage can back it: focused positive and negative fixtures cover selected rule families, and the normal fixture scan keeps representative findings across the catalogue. Syntax-sensitive rules use the Rust AST model; text rules are reserved for source/config scans such as secrets. Project rules use a read-only project context built from discovered sources, `Cargo.toml`, and `Cargo.lock`. Rules that mainly need type resolution, live registry data, whole-project call graphs, framework knowledge, or high-noise semantic inference are deferred.

The scanner intentionally complements `cargo clippy` instead of restating every lint. For example, unsafe-block findings enforce a reportable `SAFETY:` explanation for scoring, while complexity metrics produce deterministic report data for project trends.

Project-level architecture rules report structural facts from the read-only project model. They do not require type resolution, build-script execution, or Cargo metadata execution. Project-level dead-code findings use candidate wording: they skip public items, test contexts, cfg-gated items, FFI/plugin attribute exports, explicit `allow(dead_code)` contexts, names that start with `_`, files a compile-test harness feeds to the compiler (such as `tests/ui/lint.rs`), and private items whose names appear elsewhere in discovered Rust source. Comments and ordinary strings do not keep items alive; structured references such as `serde(default = "helper")`, macro registrations, and inline captures in standard formatting macros (`format!("{CONST}")`) still count as source evidence.

Partial scans suppress project-level dead-code candidates. A partial path scan reports `partial-context-rule-suppressed`. When a diff narrows the set of Rust files, the notice appears only if parsing was incomplete or the scan found a private candidate. `hook --diff` omits this informational notice even with `--fail-on-diagnostics`. Run `gruff-rs analyse .` from the project root to check all discoverable sources.

Error-handling and concurrency rules are deliberately syntactic. Production panic and placeholder findings skip test code. A `panic!` that is only named in a comment or quoted for generated code does not count, nor does one the function's rustdoc describes, under a `# Panics` heading or in prose such as `will panic`. Both concurrency rules carry medium confidence and look for narrow source patterns, such as an async function calling `std::thread::sleep` or a lock binding that appears to cross `.await`. The lock-across-await rule requires a bound, zero-argument acquisition: `.lock()` remains an explicit lock-named heuristic, while ambiguous `.read()` and `.write()` calls require the file to tie that receiver to a `Mutex` or `RwLock` type or constructor. That evidence comes from the acquiring function first and then from the rest of the file, so a guard taken from a lock-typed struct field such as `self.state.write().unwrap()` reports while an I/O or domain `read`/`write` on an unrelated receiver stays silent. Guard-preserving `.unwrap()`, `.expect(...)`, and `?` suffixes remain covered; an acquisition that is itself awaited, such as `lock().await`, takes an async-aware lock and stays silent, as do calls with arguments, immediate value extraction, explicit drops, and guards scoped out before the later await. The blocking-call rule knows `std::thread::sleep`, the common `std::fs` functions, `File::open`, `File::create`, `TcpStream::connect` and a `Command` that the function runs to its end, as with `.output()`, `.status()` or `.wait()`. It follows imports, so `fs::read(...)` after `use std::fs;` reports. It counts only what the async function does itself. A closure or a nested function stays silent, because whoever receives it decides where it runs, as `spawn_blocking` does. A closure given to a method such as `map` or `for_each` still counts, and so does an `async` block. These checks complement Clippy by making the patterns visible in Gruff reports and scoring; they do not resolve type aliases or cross-file types and do not claim runtime deadlock certainty or type-aware error taxonomy.

Security rules are deliberately narrow static signals. `security.process-command` reports a process command that runs a shell interpreter such as `sh`, `/bin/sh` or `cmd.exe`, directly or through a local binding, a program the caller or the environment chose, or an argument the caller chose. A caller's choice is a parameter, `self` included, or a value built from one in the same function: through a `let` or a destructuring pattern, a field or index read, a borrowing or copying conversion such as `as_str` or `clone`, a `format!` or `vec!` argument, or a `push` or `extend` onto a local argument vector. The process's own `env::args()` counts too. A numeric or `bool` parameter never counts. `as_str` keeps a choice only from a parameter declared as text or a local holding one, so a field's `as_str`, often an enum rendering its own name, counts as fixed, as does a value another function returned, such as a validator's result. A relative program path run in a custom working directory also reports; environment changes and a working directory for a bare program name do not trigger a finding on their own. `security.ssrf-candidate` skips a URL an earlier standalone `validate*` call checked directly and whose failure propagates with `?`, and counts a request builder's `.uri(...)` only in a function that sends a request through `send_request`, `request` or `execute`, so a request built for an in-process router or extractor stays quiet. `security.tls-verification-disabled` knows the setters of reqwest, native-tls, attohttpc, lettre, ureq, schannel and openssl, such as `danger_accept_invalid_hostnames(true)` and `set_verify_hostname(false)`. It also follows local `true` bindings into the setters that accept invalid certificates or host names. `security.weak-crypto` reports explicit weak primitive imports or constructors for review and does not claim every checksum use is exploitable. `security.insecure-rng-for-secrets` requires both a secret-like production function name and an explicit `rand::thread_rng()` or `rand::random()` call. SSRF, unsafe-deserialization, and template/XSS candidate rules use bounded same-function source evidence only; they do not perform type resolution or whole-program taint analysis.

`security.template-injection-xss` skips a direct Axum `Html(format!(...))` handler when its sole parameter is a same-file enum with only unit variants and derived `Debug`.
The format literal may print only that enum's `:?` label, by captured name or one explicit argument. Payloads, custom formatters, unknown types and other dynamic output remain reportable.

The all-interfaces check leaves CIDR values out of listener addresses. Parsed source also excludes direct string-prefix comparisons and immutable address bindings used exactly once by `Endpoint::client` or `Arc::new(...).connect`. Additional reads, macro uses, mutable or unsupported bindings and unknown consumers retain the warning; direct listener binds remain in scope.

`security.github-actions-broad-permissions` and `security.hardcoded-bind-all-interfaces` run by default. Their blind comparisons judged all one and all nine retained findings right, with seven agreeing audit labels. That is too few to establish their precision floor, but a small sample never keeps a security rule off. Set `rules.<id>.enabled: false` to turn one off. A workflow-level `contents: write` stays quiet when every job inherits the grant and references `secrets.GITHUB_TOKEN` or `github.token` in an expression, as a release workflow's jobs do; any other workflow-level write scope, such as `id-token: write`, still reports.

`security.timing-safe-comparison` reports a computed MAC compared with `==` or `!=`. A MAC here is an `hmac` or `ring::hmac` tag, the output of a password key-derivation function such as `pbkdf2` or `scrypt`, or what a top-level function of the same file returns from one. A computed hash reports only when a compared name carries a secret word such as `signature`, `password` or `session`. A comparison with a constant stays quiet, as does one with the `hmac` crate's constant-time `CtOutput`. `verify_slice`, `ring::hmac::verify` and `subtle::ConstantTimeEq` never report.

`security.jwt-verify-bypass` always reports `insecure_disable_signature_validation()` and `validate_signature = false`. A decode that skips verification, such as `jsonwebtoken::dangerous::insecure_decode` or `Token::parse_unverified`, reports when code uses its claims before checking the same token. A direct `let` binding stays quiet when it only feeds logs or goes unread. The rule can also follow a successful verification of the same local token later in the same block.

`security.plaintext-transport-literal` reports an `http://` URL naming a remote host in a request the same function sends. That covers `reqwest::get` and the `isahc` verb functions, and a request built from a `ureq`, `attohttpc` or `minreq` verb function or from a client the function constructs, once `send()`, `call()`, a `send_*()` method or `execute()` sends it. The host must be written in the literal or a constant it names. For `Url::join`, the rule needs enough literal text to tell whether the argument keeps or replaces the base origin. Loopback, unspecified, link-local and cloud metadata hosts stay quiet, as do in-process `http::Request` values and request builders that are never sent.

GitHub Actions text rules classify root `.github/workflows/*.yml`/`*.yaml`
paths as workflows. A file named exactly `action.yml` or `action.yaml` is
composite-action metadata only when supplied explicitly; directory discovery
does not recursively enable action rules. Remote shell installers and unpinned
third-party `uses:` dependencies apply to both kinds.
Step keys are read in every spelling GitHub accepts, including quoted keys such
as `- "run":` and block headers carrying an indentation or chomping indicator
(`|2`, `>-`, `|2-`). Pinning covers a step `uses:`, a job's reusable workflow
`uses:`, and container images: a `docker://` reference is exempt only when it
names an immutable `@sha256:` digest, because a tag such as `docker://alpine:latest`
still runs whatever the registry serves next. The remote-shell rule requires the
downloaded payload to reach the interpreter — a pipe always delivers it, while a
`;` or `||` command counts only when the interpreter is invoked bare or reads a
path the downloader wrote — so running a checked-in script after an unrelated
request stays silent.
Broad permissions, `pull_request_target`, and pull-request secret exposure
remain workflow-only because composite actions have no workflow `on:` or
permission contract. Pull-request gating reads the top-level `on` mapping only,
so a `with:` input or matrix key named `pull_request` is not a trigger, while a
quoted `"on":` key or quoted event name still is; secret expressions match with
or without interior whitespace. The permissions rule reports workflow-level
scoped writes unless a valid workflow confines them to one concrete job with
steps, no matrix and no reusable-workflow call. `permissions: write-all` still
reports at any level outside a step, where that key is an action input rather
than a grant; a bounded job-scoped mapping such as release-only `contents: write`
stays silent. Unknown job structure retains the warning.

An own job or step `if:` guard can silence a secret reference when exact `github.event_name` comparisons prove that scope unreachable for the detected PR event. Comparisons ignore case and support a whole expression wrapper, parentheses, negation, AND and OR. Unknown, malformed or unsupported guards and ambiguous YAML ownership retain warnings; a step guard cannot cover job/workflow env or siblings.

`sensitive-data.high-entropy-string` reports at warning with medium confidence and reads two named bars under
`rules.sensitive-data.high-entropy-string.thresholds`: `minLength` (default 32) and `entropy` (default 4.2, in bits per character). A literal must
also hold at least one letter and one digit, because a run of one character class clears the entropy bar by
construction and a digit-free mix of cases is an identifier. Text inside a PEM block whose label names no private key (a certificate, public key,
certificate request, PKCS7 bundle or CRL) never reports, because it is public by construction; a private key's block is still scanned. A block ends at
the next marker, which must close the same label, and holds only base64, a PGP checksum or armour headers once string quoting is stripped, so a secret
between two marker constants still reports. Sensitive-data rules report likely secret material directly from text. Identity-independent findings
serialize only zero-payload detector markers such as `[redacted]`, `[redacted:private-key]`, or `[redacted:connection-string:https]`, and no
source characters appear in report metadata. The 0.5 key `allowlists.secretPreviews` is removed and a configuration carrying
it is refused: markers are unconditional, so the key no longer did anything. `sensitive-data.url-embedded-credentials`
covers HTTP(S) `user:password@host` URLs and skips reserved documentation hosts and obvious placeholder credentials; database and
message-bus URL schemes have not been checked since 0.6.0 retired `sensitive-data.database-url-password`. `sensitive-data.high-entropy-string`
keeps opaque values reportable while skipping finite
complete public alphabets and formats, existing integrity literals including `sha1-`, and bounded structured names. Every name segment must fit within
32 characters and pass casing and numeric bounds; at least two word segments must supply a strict letter majority. Quoted candidates retain dots, so
opaque suffixes cannot evade the whole-value checks. It deliberately does not infer that arbitrary checksum or signature fields are safe from value
shape alone. Provider-prefixed token coverage stays under `sensitive-data.api-key-pattern` unless a separate rule ID adds distinct user-facing value;
GCP service-account key material and PHI-style identifiers have dedicated IDs because their remediation and triage differ from generic tokens.

`sensitive-data.pii-test-fixture` also reports a zero-payload marker: its message reads ``Realistic email value `[redacted:email]` found in a fixture/sample file``, and neither the matched characters nor their count appear anywhere. Because the line-scoped `stableIdentity` hashes the message, every occurrence of one category in one file shares an identity; hook new-only matching counts identical identities, as it does for every rule with a constant message.

`performance.regex-in-loop` checks repeated `Regex::new` construction inside real loop bodies. It reports a pattern written as a literal or a constant, because a pattern held in a variable can change on each pass. It ignores loop words in comments and strings and reports under maintainability because the family contract has no separate performance pillar.

Set `rules.test-quality.discarded-check.enabled: true` to flag a standalone `matches!(value, pattern);` in a Rust test. Use `assert!(matches!(value, pattern))` when the pattern is the expected outcome. A visible local macro or explicit competing import suppresses the bare-name candidate in its scope. A glob import or enclosing source file may supply a custom macro, so verify what it expands to. The rule accepts `std::matches!` and `core::matches!` when the library name is visible, their absolute paths, and direct standard imports such as `use std::{fmt, matches}`. Precision is unmeasured.

`test-quality.unwrap-in-test` allows a direct call result unwrapped inside an assertion expression when that call is the subject under test. It still reports setup/local unwraps that feed assertions because those can hide fixture failures behind a panic.

Compile-time expressions in `const` and `static` items do not count as runtime panics or unwraps. The body of a `const fn` can run at runtime and still counts.

**Test-only modules.** Gruff follows a test gate such as `#[cfg(test)]` or `#[cfg(all(test, feature = "web"))]` through `mod` declarations to nested files. It recognises a file's own `#![cfg(test)]`, literal `#[path]` attributes and declarations inside macros such as `cfg_if!`. A condition written in the branch syntax of `cfg_if!` alone does not prove a test gate.

A file can also ship in production. Gruff checks other module declarations, literal `include!` paths and Cargo targets, including paths declared in nested `Cargo.toml` files. It reads manifests as data. A production use, an ambiguous choice between `name.rs` and `name/mod.rs`, or an unreadable owner keeps production checks active. A file named `tests.rs` under an ungated `mod tests;` can therefore report both `waste.unwrap-expect` and `error-handling.production-panic`.

For a selected path or a diff, Gruff can read other discoverable sources to check ownership. Only selected files count as analysed or receive file findings. The waste rules also skip test-only macros and the contents of inline test modules. Files in `benches/` count as test code for the waste and error-handling rules, `docs.missing-panics-section` and `test-quality.long-test`. Sensitive-data rules use the separate test-path policy.

`waste.unwrap-expect` stays quiet for a call that hides no recoverable error, in any of these cases:

- Another thread has already panicked: `lock()` in a file that names `Mutex` or `RwLock`, `read()` or `write()` without arguments in a file that names `RwLock`, a wait on a condition variable, or `join()` on a thread.
- The call cannot fail: `write!` into a local `String` or `Vec<u8>`, a literal passed to `parse()`, `try_into()`, `try_from` or a `NonZero` constructor, a slice between literal bounds such as `data[4..8].try_into()`, or the first or last piece of text that `split` cuts.
- An enclosing condition, a match guard or an early return has already tested the same value, as in `if name.is_some() { name.unwrap() }`. The test no longer counts once the code can have changed the value, also later in the same loop or closure.
- The author gave the reason: an `expect` message of at least 15 characters, an `expect` constant such as `INTERNAL_ERROR`, or a comment beside the call that says why it is safe, such as `// This cannot be None because ...`. A comment that only narrates or doubts the call, or contains `TODO` or `FIXME`, gives no reason.

It also stays quiet when every unwrap or expect on the line follows a call whose outcome the source fixes: a Cargo-set variable such as `OUT_DIR` or `CARGO_CFG_TARGET_ARCH` read with `env::var` or `env::var_os` in a `build.rs`, or `CString::new`, `Regex::new`, `Url::parse` or an address `from_str` given one string literal, which succeeds or fails the same way on every run. A `CString::new` literal containing a NUL escape (`\0`, `\x00` or `\u{0}`) keeps reporting. Another variable, the same read outside a build script, a constructor given a variable, and any other unwrap on the line keep reporting.

`test-quality.long-test` counts code lines from the first assertion onward, so fixture setup before the first assertion does not trigger the rule; a test with no assertion is counted whole. Blank lines, comments, doc comments and attributes do not count. `waste.unnecessary-clone-candidate` is opt-in because ownership-preserving clones can be the more readable and verifiable choice.

`test-quality.duplicate-test-body` is enabled by default. Set `rules.test-quality.duplicate-test-body.enabled: false` to opt out. It finds three or more tests in the same module of one file whose bodies differ only in literal values. Members need identical attributes in source order, with their arguments (rustdoc excluded), the same signature apart from the name, and at least four top-level statements, the contracted Rust minimum: an assertion macro does a whole check in one statement, so a shorter test is one named case. Names, calls, assertions, operators, numeric suffixes and token delimiters stay significant, and comments and formatting are ignored. Text containing ASCII whitespace, literals inside an index or slice, record, object and map keys, and tuple field numbers such as `pair.0` stay exact. An item declared anywhere inside a test body, such as a nested function, struct or trait implementation, including one inside a block or closure, is compared exactly with its attributes and documentation, because a declaration is not case data; a constant or static declared in the body is a value and still normalizes. Attributes inside the body keep their literal arguments. Each group produces one finding at its first test, listing every member and suggesting a table-driven case loop with descriptive labels. Tests with case attributes or a `for` loop are excluded, and two matching tests are never reported. Literal payloads and module-local helpers can encode distinct contracts, so review the members before folding them.

No security rule is off by default (workspace ADR-012). `security.process-command`, `security.ssrf-candidate` and `security.unsafe-deserialization` run by default since 0.7.0; set `rules.<id>.enabled: false` to turn one off.

`ci.github-event-shell-interpolation` and `security.sql-dynamic-query` were deleted in 0.7.0, because no judged finding of either was right. A config that still names one fails to load with the rule's retirement release; `gruff-rs migrate-config` removes those entries.

## Threshold Calibration

Threshold defaults are anchored to documented peer analyzers where one exists, and called out as gruff-specific where no peer ships a comparable numeric default.

| Rule | Default | Peer anchor | Note |
| --- | --- | --- | --- |
| `complexity.cognitive` | 15 | Detekt CognitiveComplexMethod 15, PMD CognitiveComplexity 15 | Matches the Detekt/PMD consensus. A project whose reviewed dispatch style keeps functions over it can raise `rules.complexity.cognitive.threshold` in `.gruff-rs.yaml`. |
| `complexity.cyclomatic` | 10 | PMD CyclomaticComplexity 10 | Between Detekt (14) and RuboCop (7). |
| `complexity.nesting-depth` | 4 | RuboCop Metrics/BlockNesting 3 | One step looser than RuboCop's Ruby default. |
| `architecture.large-module` | 25 items | Detekt LargeClass 600 lines (different unit) | Gruff measures public-or-visible item count per module, not raw lines; not directly comparable. |
| `architecture.module-fan-out` | 8 | none | Gruff-specific; PMD CouplingBetweenObjects exists but its threshold is not documented in the neighbor studies. |
| `architecture.public-api-surface` | 12 items | none | Gruff-specific external-public count; PMD TooManyMethods is the nearest peer concept. |
| `dependency.duplicate-locked-version` | 2 | none | Cargo-specific; no peer analyzer ships this check. A package duplicated only by other duplicated packages does not report. |
| `size.file-length` | 1000 (substantive) | family ratification 2026-08-05 | Counts code lines outside an inline `#[cfg(test)]` module, at error severity from 1500 and as an advisory notice below it, unified across the gruff family; blank, comment, doc-comment and attribute lines are free, and a test module over the same threshold is a second finding, advisory by default; Detekt LargeClass is 600 raw, PMD 1500 NCSS, RuboCop 250. |
| `size.function-length` | 50 | Detekt LongMethod 60, PMD NcssCount 60 | Counts code lines from the declaration line to the closing brace; blank, comment, doc-comment and attribute lines inside the function do not count; slightly stricter than Detekt/PMD and far looser than RuboCop's 10-line Ruby default. |
| `size.parameter-count` | 7 | Clippy `too_many_arguments` 7 | Aligned to Clippy. Idiomatic Rust tolerates 6-7 params (builders, context structs). Trait methods report on the declaration, including required methods without bodies. |
| `test-quality.long-test` | 120 | RuboCop RSpec/ExampleLength 25 (unit only) | Gruff-specific; counts code lines from the first assertion, or across the whole test when it has none, so setup-heavy integration tests are not penalised for fixture construction. |

## Confidence evidence

A rule's confidence follows its measured precision: high at an error-adjusted score of 0.85 or more, medium from 0.70, low below, and a raise needs the lower bound of its 95% interval to clear the new band. Every built-in finding carries its rule's confidence. These default-on rules have no measurement that sets their confidence, so the value below is inherited, not measured:

| Rule | Confidence | Measurement |
|---|---|---|
| `architecture.large-module` | high | insufficient |
| `architecture.module-fan-out` | high | insufficient |
| `architecture.public-api-surface` | high | insufficient |
| `concurrency.blocking-call-in-async` | medium | unmeasured |
| `concurrency.lock-across-await` | medium | unmeasured |
| `dead-code.unused-private-item-candidate` | medium | insufficient |
| `dependency.git-source` | high | unmeasured |
| `dependency.git-unpinned-revision` | high | unmeasured |
| `dependency.missing-package-metadata` | high | unmeasured |
| `dependency.wildcard-version` | high | unmeasured |
| `docs.missing-panics-section` | high | insufficient |
| `docs.missing-readme` | high | unmeasured |
| `docs.missing-safety-section` | high | unmeasured |
| `modernisation.manual-contains` | medium | unmeasured |
| `modernisation.manual-strip-prefix` | medium | unmeasured |
| `modernisation.manual-unwrap-or-default` | medium | unmeasured |
| `modernisation.question-mark-candidate` | medium | unmeasured |
| `naming.identifier-shadow` | high | insufficient |
| `performance.regex-in-loop` | high | unmeasured |
| `security.github-actions-broad-permissions` | medium | too-few |
| `security.github-actions-pull-request-target` | medium | unmeasured |
| `security.github-actions-remote-shell` | high | too-few |
| `security.github-actions-secrets-in-pr` | medium | unmeasured |
| `security.hardcoded-bind-all-interfaces` | high | too-few |
| `security.insecure-rng-for-secrets` | medium | unmeasured |
| `security.jwt-verify-bypass` | medium | unmeasured |
| `security.plaintext-transport-literal` | medium | unmeasured |
| `security.template-injection-xss` | medium | unmeasured |
| `security.timing-safe-comparison` | medium | unmeasured |
| `security.tls-verification-disabled` | high | too-few |
| `security.weak-crypto` | medium | too-few |
| `security.xxe-candidate` | medium | unmeasured |
| `sensitive-data.api-key-pattern` | high | unmeasured |
| `sensitive-data.aws-access-key` | high | unmeasured |
| `sensitive-data.gcp-service-account-key` | high | unmeasured |
| `sensitive-data.jwt-token` | high | unmeasured |
| `sensitive-data.phi-pattern` | high | unmeasured |
| `sensitive-data.pii-test-fixture` | high | unmeasured |
| `sensitive-data.url-embedded-credentials` | high | too-few |
| `size.parameter-count` | high | too-few |
| `test-quality.ignored-without-reason` | high | unmeasured |
| `test-quality.long-test` | high | unmeasured |
| `test-quality.trivial-assertion` | high | unmeasured |

## Deferred

- Type-aware unused symbol and call-graph dead-code certainty. Peer unlocks:
  rust-analyzer HIR/Semantics APIs and Clippy late-pass boundaries, but ADR-008
  requires no-execute default analysis.
- Module cycle, coupling, and crate-graph rules that need a reliable import
  graph. Peer unlocks: rust-analyzer crate graphs and semantic databases;
  default gruff scans still avoid Cargo/build-script execution.
- Vulnerability advisory, package freshness, and license policy checks that need live external data or organization-specific policy.
- Framework-specific test rules for mocking, fixtures, async runtimes, and data
  providers. Peer unlocks: rust-analyzer path/type resolution can identify
  framework APIs, but framework policy remains external.
- Broad error swallowing, excessive task spawning, runtime deadlock detection,
  and type-aware error taxonomy. Peer unlocks: rust-analyzer type/method
  resolution and Clippy late lint passes; runtime certainty remains out of
  static-scan scope.
- Type-aware allocation analysis, needless collection-before-iteration claims,
  large-literal allocation claims, benchmarks, and runtime profiling ingestion.
  Peer unlocks: rust-analyzer type inference and Clippy performance lint
  structure; profiling remains external data.
- Automatic fixes. Peer unlocks: Ruff, Biome, Clippy, rust-analyzer, and
  RuboCop all separate fix safety from severity; ADR-007 requires explicit
  safe/unsafe metadata before any gruff fix mode.
- Additional dedicated CI renderers such as Checkstyle XML and Code Climate
  JSON. Peer unlocks: Detekt, PMD, Semgrep, and golangci-lint; ADR-006 keeps
  these as renderers over `gruff.analysis.v3`. SARIF and GitHub annotations
  already ship.
- A gruff-specific source-suppression comment. Since 0.6.0, Rust `allow` and
  `expect` attributes for the six mapped lints and `zizmor: ignore[...]`
  comments suppress matching findings (see `configuration.md`); a comment
  syntax of gruff's own is still deferred. Peer unlocks: Detekt source
  suppressions and RuboCop TODO config; ADR-009 keeps discovery ignores separate
  from report suppressions.
