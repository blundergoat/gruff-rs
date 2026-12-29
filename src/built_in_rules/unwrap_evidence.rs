//! Recognise unwraps that hide no recoverable error, so `waste.unwrap-expect` reports only calls worth changing.
//!
//! An unwrap is accepted when the code around it shows one of these reasons:
//! - another thread has already panicked, as with a poisoned `Mutex`;
//! - the call cannot fail, as when formatting into a `String` or parsing a literal;
//! - an enclosing condition or an early return has already checked the value;
//! - the author wrote the reason in the `expect` message or in a comment beside the call.
//!
//! The evidence is syntactic, and any shape it does not recognise keeps its finding.

use super::*;
use std::borrow::Cow;
use std::ops::Range;

/// Methods that take something out of their receiver, so what was known about it no longer holds.
const TAKES_OUT: &[&str] = &[
    "take",
    "take_if",
    "pop",
    "pop_if",
    "pop_front",
    "pop_back",
    "pop_first",
    "pop_last",
    "next",
    "next_back",
    "nth",
    "next_if",
    "next_if_eq",
    "by_ref",
    "recv",
    "try_recv",
    "remove",
    "remove_entry",
    "swap_remove",
    "clear",
    "drain",
    "retain",
    "retain_mut",
    "truncate",
    "resize",
    "split_off",
    "set",
];

/// Methods that change a key or an index in place, so an earlier lookup with it says nothing about the next one.
///
/// What they add to a collection cannot make it empty, so that fact about their own receiver still holds. A text can end differently afterwards.
const CHANGES_KEY: &[&str] = &[
    "push",
    "push_str",
    "insert",
    "insert_str",
    "extend",
    "append",
    "make_ascii_lowercase",
    "make_ascii_uppercase",
];

/// Methods that read state another thread can change, so a second call may give another answer than the one that was checked.
const READS_SHARED: &[&str] = &["lock", "try_lock", "read", "write", "load", "upgrade"];

/// Loops, closures and macros are read again for each one around them, so inside more of them than this nothing is known.
const MAX_REREADS: usize = 8;

/// Most facts that are kept at once, because each change in the code is compared with all of them.
const MAX_FACTS: usize = 50;

/// Longest expression that is compared with others. A longer one is never the same value written twice.
const MAX_NAME_BYTES: usize = 200;

/// Most calls and fields in a row in an expression that is compared with others, because finding its start follows all of them.
const MAX_CHAIN: usize = 50;

/// Blank the method name of each accepted `unwrap` and `expect` call, so a line keeps its finding only for the calls that are left.
///
/// `code` is the runtime code with strings and comments blanked, and `ast` is its syntax tree.
/// `source` is the same text with strings and comments intact. Both texts use the parser's byte offsets.
/// Returns `code` with the same length and line breaks, borrowed when no call is accepted.
pub(crate) fn mask_accepted_unwraps<'a>(
    code: &'a str,
    source: &str,
    ast: &syn::File,
) -> Cow<'a, str> {
    let mut masked = Cow::Borrowed(code);
    if !code.contains("unwrap") && !code.contains("expect") {
        return masked;
    }
    let commented = strip_rust_string_literals(source);
    let mut evidence = UnwrapEvidence {
        source,
        lines: commented
            .lines()
            .map(|line| {
                let (code, comment) = line.split_at(line.find("//").unwrap_or(line.len()));
                (code.trim(), comment)
            })
            .collect(),
        has_std_lock: code.contains("Mutex") || code.contains("RwLock"),
        has_rw_lock: code.contains("RwLock"),
        changing_methods: changing_methods(ast),
        comments: BTreeMap::new(),
        unexplained: Vec::new(),
        references: BTreeSet::new(),
        variables: ScopedNames::default(),
        checked: Vec::new(),
        dropped: Vec::new(),
        rereads: 0,
        is_rehearsal: false,
        accepted: Vec::new(),
    };
    evidence.visit_file(ast);
    // Calls outside of any statement, as in the value of a static.
    let calls = std::mem::take(&mut evidence.unexplained);
    evidence.accept_explained(calls, 0);
    for name in evidence.accepted {
        let blank = " ".repeat(name.len());
        masked.to_mut().replace_range(name, &blank);
    }
    masked
}

/// Something the enclosing code has already established about a value.
///
/// The text names the value, as `UnwrapEvidence::subject` writes it.
#[derive(Clone, PartialEq)]
enum Checked {
    /// The value is `Some` or `Ok`.
    Present(String),
    /// The collection has at least one element.
    NotEmpty(String),
}

impl Checked {
    /// Returns the text that names the value.
    fn value(&self) -> &str {
        let (Checked::Present(value) | Checked::NotEmpty(value)) = self;
        value
    }
}

/// Walks one file in source order, carrying what the enclosing code has established.
struct UnwrapEvidence<'a> {
    source: &'a str,
    /// The trimmed code and the `//` comment of each line, with the text of strings blanked.
    lines: Vec<(&'a str, &'a str)>,
    has_std_lock: bool,
    has_rw_lock: bool,
    /// Methods that can change the value they are called on, including those of this file that take `&mut self`.
    changing_methods: BTreeSet<String>,
    /// For each line that a call has asked about, what `comment_at` returns.
    comments: BTreeMap<usize, (bool, bool)>,
    /// Where the method names stand of those calls in the current statement that only a comment can still explain.
    unexplained: Vec<proc_macro2::Span>,
    /// The parameters of the current function that are `&mut` references, so passing one on by name lets other code change the value.
    references: BTreeSet<String>,
    /// The variables in scope, and whether each is a `String` or `Vec<u8>`, which formatting can always write to.
    variables: ScopedNames<bool>,
    /// What is known at this point, innermost last. A fact that later code made invalid is `None`.
    checked: Vec<Option<Checked>>,
    /// The facts that code made invalid, each with its place in `checked`.
    dropped: Vec<(usize, Checked)>,
    /// How many loops, closures and macros are around this point.
    rereads: usize,
    /// True while a loop or closure is read only to learn what it changes.
    is_rehearsal: bool,
    accepted: Vec<Range<usize>>,
}

impl UnwrapEvidence<'_> {
    /// Decide whether `call`, an `unwrap()` or `expect(…)`, needs no finding, whatever the comments say.
    ///
    /// Returns true when any other reason in the module description applies, and false otherwise.
    fn is_accepted(&self, call: &syn::ExprMethodCall) -> bool {
        call.args.first().is_some_and(is_explained_by_message)
            || self.cannot_hide_an_error(&call.receiver)
            || self.is_checked(&call.receiver)
    }

    /// Accept each of `calls` with a comment that says why it cannot panic, at its own line or at one-based line `statement`, where its statement starts.
    ///
    /// Each call is given as the place of its method name.
    /// Returns unit.
    fn accept_explained(&mut self, calls: Vec<proc_macro2::Span>, statement: usize) {
        for name in calls {
            let (has_reason, has_doubt) = self.comment_at(line_from_span(name.start()));
            let (has_reason_above, has_doubt_above) = self.comment_at(statement);
            if (has_reason || has_reason_above) && !has_doubt && !has_doubt_above {
                self.accepted.push(name.byte_range());
            }
        }
    }

    /// Report whether `receiver` fails only after another thread's panic, or cannot fail at all.
    ///
    /// Returns true for a poisonable lock, a thread join, a write into memory, or a value fixed by literals.
    fn cannot_hide_an_error(&self, receiver: &syn::Expr) -> bool {
        match receiver {
            syn::Expr::MethodCall(call) => {
                match (call.method.to_string().as_str(), call.args.len()) {
                    ("read" | "write", 0) => self.has_rw_lock,
                    ("lock", 0)
                    | ("wait", 1)
                    | ("wait_while" | "wait_timeout", 2)
                    | ("wait_timeout_while", 3) => self.has_std_lock,
                    ("join", 0) => true,
                    ("parse", 0) => matches!(bare(&call.receiver), syn::Expr::Lit(_)),
                    ("try_into", 0) => is_fixed_input(bare(&call.receiver)),
                    ("next" | "last" | "next_back", 0) => is_split(&call.receiver),
                    _ => false,
                }
            }
            syn::Expr::Macro(expression) => self.writes_to_memory(&expression.mac),
            syn::Expr::Call(call) => is_literal_conversion(call),
            _ => false,
        }
    }

    /// Report whether `mac` is `write!` or `writeln!` into one of the function's in-memory buffers.
    ///
    /// Returns true when the first argument names such a buffer, and false for any other macro or target.
    fn writes_to_memory(&self, mac: &syn::Macro) -> bool {
        (mac.path.is_ident("write") || mac.path.is_ident("writeln"))
            && macro_arguments(mac)
                .first()
                .is_some_and(|target| self.variables.get(&self.subject(target)) == Some(&true))
    }

    /// Report whether the enclosing code has shown that `receiver` holds a value.
    ///
    /// Returns true when the same expression was tested, or when it takes an element from a collection known not to be empty.
    fn is_checked(&self, receiver: &syn::Expr) -> bool {
        const TAKES_ELEMENT: &[&str] = &[
            "first",
            "last",
            "front",
            "back",
            "pop",
            "pop_front",
            "pop_back",
            "next",
            "next_back",
            "max",
            "min",
        ];
        let is_known = |fact: Checked| self.checked.contains(&Some(fact));
        if is_known(Checked::Present(self.subject(receiver))) {
            return true;
        }
        let syn::Expr::MethodCall(call) = receiver else {
            return false;
        };
        let method = call.method.to_string();
        let value = self.subject(&call.receiver);
        call.args.is_empty()
            && ((method == "take" && is_known(Checked::Present(value.clone())))
                || (TAKES_ELEMENT.contains(&method.trim_end_matches("_mut"))
                    && is_known(Checked::NotEmpty(value))))
    }

    /// Judge the comment that trails one-based `line` or stands directly above it.
    ///
    /// Each line is judged once, because thousands of calls can share one long comment.
    /// Returns whether it says why a call cannot panic, and whether it doubts that or marks work still to do. One that only narrates does neither.
    fn comment_at(&mut self, line: usize) -> (bool, bool) {
        static REASON_REGEX: OnceLock<Regex> = OnceLock::new();
        static DOUBT_REGEX: OnceLock<Regex> = OnceLock::new();
        if let Some(judged) = self.comments.get(&line) {
            return *judged;
        }
        let trailing = line.checked_sub(1).and_then(|index| self.lines.get(index));
        let mut comment: Vec<&str> = trailing
            .map(|(_, comment)| *comment)
            .into_iter()
            .chain(self.comment_above(line))
            .collect();
        // The parts were collected from the call upwards, and a reader starts at the top.
        comment.reverse();
        let comment = comment.join(" ");
        let has_reason = static_regex(
            &REASON_REGEX,
            r"(?ix)
            \b(?:invariant|infallible|guarantee[ds])\b
            | \b(?:cannot|can't|never|won't|shouldn't)\s+(?:ever\s+)?(?:fail|panic|happen|be\s+`?(?:none|empty|err)\b)
            | \b(?:safe|fine|ok|okay|unreachable|because|since)\b [^(] .* \bunwrap
            | \bunwrap .* \s(?:safe|fine|ok|okay|unreachable|because|since)\b",
        )
        .is_match(&comment);
        let has_doubt = static_regex(
            &DOUBT_REGEX,
            r"(?x)
            \b(?:TODO|FIXME|XXX|HACK)\b
            | (?i:(?:\b(?:not|no|nothing)|n't)\s+(?:\w+\s+)?(?:safe|fine|ok|okay|guarantee[ds]?)\b)",
        )
        .is_match(&comment);
        self.comments.insert(line, (has_reason, has_doubt));
        (has_reason, has_doubt)
    }

    /// Read the block of `//` comment lines that ends directly above one-based line `below`.
    ///
    /// Returns its lines from the last to the first, or nothing when code, a blank line or rustdoc stands there.
    fn comment_above(&self, below: usize) -> impl Iterator<Item = &str> {
        let above = self.lines.get(..below.saturating_sub(1));
        above
            .unwrap_or_default()
            .iter()
            .rev()
            .take_while(|(code, comment)| {
                code.is_empty() && comment.starts_with("//") && !comment.starts_with("///")
            })
            .map(|(_, comment)| *comment)
    }

    /// Name the value `expr` reads, so a check and a later use of it compare equal.
    ///
    /// Returns the `text` of `bare(expr)`, with `get_mut(…)` and its like written as the shared form.
    /// It is empty, which equals no known value, when `value_range` finds none.
    fn subject(&self, expr: &syn::Expr) -> String {
        let range = value_range(bare(expr)).unwrap_or_default();
        self.text(range).replace("_mut(", "(")
    }

    /// Copy the text at the byte offsets in `range` from the source, without the whitespace outside its string literals.
    ///
    /// Returns an empty text when it is longer than `MAX_NAME_BYTES`.
    fn text(&self, range: Range<usize>) -> String {
        let text = self.source.get(range);
        let text = text.filter(|text| text.len() <= MAX_NAME_BYTES);
        let mut in_string = false;
        let mut is_escaped = false;
        text.unwrap_or_default()
            .chars()
            .filter(|letter| {
                in_string ^= *letter == '"' && !is_escaped;
                is_escaped = *letter == '\\' && !is_escaped;
                in_string || !letter.is_whitespace()
            })
            .collect()
    }

    /// Say what is known about the values in `condition` once it evaluates to `outcome`.
    ///
    /// Returns the facts, or an empty list for a condition with an unrecognised shape.
    fn facts(&self, condition: &syn::Expr, outcome: bool) -> Vec<Checked> {
        match condition {
            syn::Expr::Paren(group) => self.facts(&group.expr, outcome),
            syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Not(_)) => {
                self.facts(&unary.expr, !outcome)
            }
            syn::Expr::Binary(binary) => match (&binary.op, outcome) {
                (syn::BinOp::And(_), true) | (syn::BinOp::Or(_), false) => {
                    let mut facts = self.facts(&binary.left, outcome);
                    facts.extend(self.facts(&binary.right, outcome));
                    facts
                }
                // `items.len() == 1`, `>= 2`, `> 0` and `!= 0` all leave at least one element.
                (syn::BinOp::Eq(_), true)
                | (syn::BinOp::Ne(_), false)
                | (syn::BinOp::Ge(_), true)
                | (syn::BinOp::Lt(_), false) => self.length_fact(binary, |bound| bound >= 1),
                (syn::BinOp::Gt(_), true) | (syn::BinOp::Le(_), false) => {
                    self.length_fact(binary, |_| true)
                }
                (syn::BinOp::Ne(_), true) | (syn::BinOp::Eq(_), false) => {
                    self.length_fact(binary, |bound| bound == 0)
                }
                _ => Vec::new(),
            },
            syn::Expr::MethodCall(call) => self.call_fact(call, outcome).into_iter().collect(),
            _ => Vec::new(),
        }
    }

    /// Read the fact in `binary`, a comparison of a collection's `len()` with the literal on its right.
    ///
    /// `leaves_element` says for which literals the comparison shows that there is an element.
    /// Returns that the collection is not empty, or an empty list for another literal or any other comparison.
    fn length_fact(
        &self,
        binary: &syn::ExprBinary,
        leaves_element: impl Fn(usize) -> bool,
    ) -> Vec<Checked> {
        match (&*binary.left, integer(&binary.right)) {
            (syn::Expr::MethodCall(call), Some(bound))
                if call.method == "len"
                    && leaves_element(bound)
                    && is_bound_value(&call.receiver) =>
            {
                vec![Checked::NotEmpty(self.subject(&call.receiver))]
            }
            _ => Vec::new(),
        }
    }

    /// Say what a test method such as `is_some()` or `starts_with(…)` shows once `call` has returned `outcome`.
    ///
    /// A prefix test proves the matching `strip_prefix`, and a key test proves the matching `get`.
    /// Returns `None` when the method tests something else, or a value that asking again could change, such as `words.next()` or `owner.upgrade()`.
    fn call_fact(&self, call: &syn::ExprMethodCall, outcome: bool) -> Option<Checked> {
        if !is_bound_value(&call.receiver) {
            return None;
        }
        let value = self.subject(&call.receiver);
        let mut called = value
            .split('.')
            .filter_map(|part| Some(part.split_once('(')?.0));
        let can_change =
            |name: &str| self.changing_methods.contains(name) || READS_SHARED.contains(&name);
        if value.contains("&mut") || called.any(can_change) {
            return None;
        }
        let parentheses = call.paren_token.span;
        let inside = parentheses.open().byte_range().end..parentheses.close().byte_range().start;
        let argument = self.text(inside);
        let proved = match (call.method.to_string().as_str(), outcome) {
            // A closure that names the value itself can replace it, as in `value.is_some_and(|_| { value = None; true })`.
            // In `value.is_some_and(|value| value > 3)` the name stands for the closure's own parameter.
            ("is_some_and" | "is_ok_and", true)
                if mentions(&argument, &value) && !has_parameter(&call.args, &value) =>
            {
                return None
            }
            ("is_some" | "is_ok" | "is_some_and" | "is_ok_and", true)
            | ("is_none" | "is_err", false) => return Some(Checked::Present(value)),
            ("is_empty", false) => return Some(Checked::NotEmpty(value)),
            ("starts_with", true) => "strip_prefix",
            ("ends_with", true) => "strip_suffix",
            ("contains_key", true) => "get",
            _ => return None,
        };
        if !call.args.iter().all(is_bound_value) {
            return None;
        }
        // A formatter adds a comma when the argument stands on a line of its own.
        let argument = argument.trim_end_matches(',');
        Some(Checked::Present(format!("{value}.{proved}({argument})")))
    }

    /// Remember what `condition` shows once it evaluates to `outcome`, for the code that runs only then.
    ///
    /// `before` is the length of `dropped` from before the condition was visited. A fact that its own later part made invalid,
    /// as in `queue.is_empty() || queue.pop() == Some(0)`, is left out.
    /// Returns unit.
    fn learn(&mut self, condition: &syn::Expr, outcome: bool, before: usize) {
        let mut facts = self.facts(condition, outcome);
        facts.retain(|fact| !fact.value().is_empty());
        facts.truncate(MAX_FACTS.saturating_sub(self.checked.len()));
        let dropped = self.dropped.get(before..).unwrap_or_default();
        facts.retain(|fact| dropped.iter().all(|(_, dropped)| dropped != fact));
        self.checked.extend(facts.into_iter().map(Some));
    }

    /// Run `visit`, then drop the variables and facts that it added. An older fact that it made invalid stays dropped. Returns unit.
    fn in_scope(&mut self, visit: impl FnOnce(&mut Self)) {
        let (variables, facts) = (self.variables.start_scope(), self.checked.len());
        visit(self);
        self.variables.end_scope(variables);
        self.checked.truncate(facts);
    }

    /// Visit `condition`, then remember what it shows once it evaluates to `outcome`.
    ///
    /// The parts of an `&&` or `||` chain run one after another, so each is read with what those before it have shown.
    /// Returns unit.
    fn visit_condition(&mut self, condition: &syn::Expr, outcome: bool) {
        match condition {
            syn::Expr::Binary(chain) if decided_by_left(&chain.op) == Some(!outcome) => {
                self.visit_condition(&chain.left, outcome);
                self.visit_condition(&chain.right, outcome);
            }
            _ => {
                let before = self.dropped.len();
                self.visit_expr(condition);
                self.learn(condition, outcome, before);
            }
        }
    }

    /// Run `visit` for the code of a loop or closure, which may run more than once.
    ///
    /// The first pass accepts nothing and forgets what the code changes, so the second pass judges it as a later run would find it.
    /// Returns unit.
    fn visit_repeated(&mut self, visit: impl Fn(&mut Self)) {
        self.rereads += 1;
        if self.rereads > MAX_REREADS {
            self.checked.fill(None);
        } else if !self.is_rehearsal {
            self.is_rehearsal = true;
            self.in_scope(&visit);
            self.is_rehearsal = false;
        }
        self.in_scope(visit);
        self.rereads -= 1;
    }

    /// Drop every fact that mentions `changed`, because the code just changed or replaced that value. Returns unit.
    fn forget(&mut self, changed: &str) {
        self.forget_where(|value| mentions(value, changed));
    }

    /// Drop every fact that looks something up with `changed`, as in `map.get(&changed)`, or says how it starts or ends, as in
    /// `changed.strip_suffix("a")`, because the code just added to it. Returns unit.
    fn forget_lookups(&mut self, changed: &str) {
        self.forget_where(|value| {
            let is_about_an_end =
                value.contains(".strip_prefix(") || value.contains(".strip_suffix(");
            let arguments = value.split_once('(').map(|(_, arguments)| arguments);
            is_about_an_end && mentions(value, changed)
                || arguments.is_some_and(|arguments| mentions(arguments, changed))
        });
    }

    /// Drop every fact whose value `is_changed` picks out. Returns unit.
    fn forget_where(&mut self, is_changed: impl Fn(&str) -> bool) {
        for (place, fact) in self.checked.iter_mut().enumerate() {
            if fact.as_ref().is_some_and(|fact| is_changed(fact.value())) {
                self.dropped.extend(fact.take().map(|fact| (place, fact)));
            }
        }
    }

    /// Drop every fact about a `&mut` parameter that `arguments` hand on by name, as in `refill(queue)`. Returns unit.
    fn forget_handed_on<'e>(&mut self, arguments: impl IntoIterator<Item = &'e syn::Expr>) {
        for argument in arguments {
            let syn::Expr::Path(variable) = argument else {
                continue;
            };
            let name = variable.path.get_ident().map(ToString::to_string);
            if let Some(name) = name.filter(|name| self.references.contains(name)) {
                self.forget(&name);
            }
        }
    }

    /// Visit the `body` of one function with its own facts and variables, starting from the parameters in `signature`. Returns unit.
    fn visit_body(&mut self, signature: &syn::Signature, body: &syn::Block) {
        let outer_variables = std::mem::take(&mut self.variables);
        let outer_facts = std::mem::take(&mut self.checked);
        let outer_dropped = std::mem::take(&mut self.dropped);
        let references = mutable_references(signature);
        let outer_references = std::mem::replace(&mut self.references, references);
        let buffers = signature.inputs.iter().filter_map(|input| match input {
            FnArg::Typed(typed) if is_memory_buffer_type(&typed.ty) => binding_name(&typed.pat),
            _ => None,
        });
        for name in buffers {
            self.variables.define(name, true);
        }
        self.visit_block(body);
        self.variables = outer_variables;
        self.checked = outer_facts;
        self.dropped = outer_dropped;
        self.references = outer_references;
    }
}

impl<'ast> Visit<'ast> for UnwrapEvidence<'_> {
    /// Judge the free function in `item` on its own. Returns unit.
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.visit_body(&item.sig, &item.block);
    }

    /// Judge the method in `item` on its own. Returns unit.
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.visit_body(&item.sig, &item.block);
    }

    /// Judge the trait method in `item` on its own, when it has a body. Returns unit.
    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(body) = &item.default {
            self.visit_body(&item.sig, body);
        }
    }

    /// Carry the opposite of an early-return condition, such as `if items.is_empty() { return; }`, into the rest of `block`.
    ///
    /// The code after a block that leaves runs only when the block did not, so the facts that it dropped come back.
    /// A rehearsal leaves them dropped, because the next run of the loop or closure can see the change.
    /// Returns unit.
    fn visit_block(&mut self, block: &'ast syn::Block) {
        let dropped = self.dropped.len();
        self.in_scope(|this| {
            for statement in &block.stmts {
                let before = this.dropped.len();
                this.visit_stmt(statement);
                if let syn::Stmt::Expr(syn::Expr::If(guard), _) = statement {
                    if guard.else_branch.is_none() && always_leaves(&guard.then_branch) {
                        this.learn(&guard.cond, false, before);
                    }
                }
            }
        });
        if always_leaves(block) && !self.is_rehearsal {
            for (place, fact) in self.dropped.drain(dropped..) {
                if let Some(known) = self.checked.get_mut(place) {
                    *known = Some(fact);
                }
            }
        }
    }

    /// Read a block with a label as code that may run more than once, because `break 'label` hands its changes to the code after it. Returns unit.
    fn visit_expr_block(&mut self, block: &'ast syn::ExprBlock) {
        if block.label.is_some() {
            self.visit_repeated(|this| this.visit_block(&block.block));
        } else {
            self.visit_block(&block.block);
        }
    }

    /// Read an `async` block as code that may run more than once, because its `return` hands its changes to the code after it. Returns unit.
    fn visit_expr_async(&mut self, block: &'ast syn::ExprAsync) {
        self.visit_repeated(|this| this.visit_block(&block.block));
    }

    /// Read `statement`, then look above its first line for a comment that explains the calls still left in it. Returns unit.
    fn visit_stmt(&mut self, statement: &'ast syn::Stmt) {
        let outer = std::mem::take(&mut self.unexplained);
        syn::visit::visit_stmt(self, statement);
        let calls = std::mem::replace(&mut self.unexplained, outer);
        // Finding where a statement starts reads all of it, so statements without such a call are left out.
        if !calls.is_empty() {
            self.accept_explained(calls, line_from_span(statement.span().start()));
        }
    }

    /// Track whether `local` binds an in-memory buffer or a `&mut` reference. Its value is read before its name hides an earlier one.
    ///
    /// Returns unit.
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            self.visit_local_init(init);
        }
        self.visit_pat(&local.pat);
        let is_buffer = match &local.pat {
            syn::Pat::Type(typed) => is_memory_buffer_type(&typed.ty),
            _ => matches!(&local.init, Some(init) if is_memory_buffer_value(&init.expr)),
        };
        let is_mutable_borrow = matches!(&local.init, Some(init) if matches!(&*init.expr, syn::Expr::Reference(borrow) if borrow.mutability.is_some()));
        if let Some(name) = binding_name(&local.pat) {
            if is_mutable_borrow {
                self.references.insert(name.clone());
            }
            if is_buffer {
                self.variables.define(name, true);
            }
        }
    }

    /// Forget what was known about the name that `pattern` binds, which now stands for another value. Returns unit.
    fn visit_pat_ident(&mut self, pattern: &'ast syn::PatIdent) {
        syn::visit::visit_pat_ident(self, pattern);
        let name = pattern.ident.to_string();
        self.forget(&name);
        self.variables.define(name, false);
    }

    /// Carry the condition of `branch` into the block where it holds, and its opposite into the `else`. Returns unit.
    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        let before = self.dropped.len();
        self.in_scope(|this| {
            this.visit_condition(&branch.cond, true);
            this.visit_block(&branch.then_branch);
        });
        if let Some((_, otherwise)) = &branch.else_branch {
            self.in_scope(|this| {
                this.learn(&branch.cond, false, before);
                this.visit_expr(otherwise);
            });
        }
    }

    /// Read the value of the `let` condition `binding` before its pattern, whose names stand for something else. Returns unit.
    fn visit_expr_let(&mut self, binding: &'ast syn::ExprLet) {
        self.visit_expr(&binding.expr);
        self.visit_pat(&binding.pat);
    }

    /// Carry the condition of `repeat` into its body. Both may run more than once. Returns unit.
    fn visit_expr_while(&mut self, repeat: &'ast syn::ExprWhile) {
        self.visit_repeated(|this| {
            this.visit_condition(&repeat.cond, true);
            this.visit_block(&repeat.body);
        });
    }

    /// Read what `repeat` runs over once, and its body as code that may run more than once. Returns unit.
    fn visit_expr_for_loop(&mut self, repeat: &'ast syn::ExprForLoop) {
        self.visit_expr(&repeat.expr);
        self.visit_repeated(|this| {
            this.visit_pat(&repeat.pat);
            this.visit_block(&repeat.body);
        });
    }

    /// Read the body of `repeat` as code that may run more than once. Returns unit.
    fn visit_expr_loop(&mut self, repeat: &'ast syn::ExprLoop) {
        self.visit_repeated(|this| this.visit_block(&repeat.body));
    }

    /// Read `closure` as code that may run more than once. Returns unit.
    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        self.visit_repeated(|this| syn::visit::visit_expr_closure(this, closure));
    }

    /// Carry the left side of `&&` or `||` in `binary` into the right side, and forget what `+=` and its like change. Returns unit.
    fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
        if let Some(decided) = decided_by_left(&binary.op) {
            return self.in_scope(|this| {
                this.visit_condition(&binary.left, !decided);
                this.visit_expr(&binary.right);
            });
        }
        syn::visit::visit_expr_binary(self, binary);
        if is_assignment(&binary.op) {
            self.forget(&self.subject(&binary.left));
        }
    }

    /// Carry the guard of a match `arm` into its body. The names in its pattern are new, so they come first. Returns unit.
    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.in_scope(|this| {
            if let syn::Pat::Guard(guarded) = &arm.pat {
                this.visit_pat(&guarded.pat);
                this.visit_condition(&guarded.guard, true);
            } else {
                this.visit_pat(&arm.pat);
            }
            this.visit_expr(&arm.body);
        });
    }

    /// Forget what was known about the target of `assignment`, or about each one in `(first, last) = …`. Returns unit.
    fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
        syn::visit::visit_expr_assign(self, assignment);
        let mut targets = vec![&*assignment.left];
        while let Some(target) = targets.pop() {
            match target {
                syn::Expr::Tuple(tuple) => targets.extend(&tuple.elems),
                syn::Expr::Array(array) => targets.extend(&array.elems),
                _ => self.forget(&self.subject(target)),
            }
        }
    }

    /// Forget what was known about the value that a `&mut` in `reference` hands to other code. Returns unit.
    fn visit_expr_reference(&mut self, reference: &'ast syn::ExprReference) {
        syn::visit::visit_expr_reference(self, reference);
        if reference.mutability.is_some() {
            self.forget(&self.subject(&reference.expr));
        }
    }

    /// Read `call`, then forget what was known about each value that it can change. Returns unit.
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        syn::visit::visit_expr_call(self, call);
        self.forget_handed_on(&call.args);
    }

    /// Judge `call` when it is an unwrap, and forget what was known about a value once a method can have changed it. Returns unit.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        if matches!(name.as_str(), "unwrap" | "expect") && !self.is_rehearsal {
            if self.is_accepted(call) {
                self.accepted.push(call.method.span().byte_range());
            } else {
                self.unexplained.push(call.method.span());
            }
        }
        syn::visit::visit_expr_method_call(self, call);
        self.forget_handed_on(&call.args);
        // `text.chars().next()` advances an iterator of its own, not `text`, and `items.iter().take(3)` takes nothing out.
        let is_own_iterator = match name.as_str() {
            "next" | "next_back" | "nth" | "by_ref" => {
                matches!(&*call.receiver, syn::Expr::MethodCall(_))
            }
            "take" => !call.args.is_empty(),
            _ => false,
        };
        if self.changing_methods.contains(&name) && !is_own_iterator {
            self.forget(&self.subject(&call.receiver));
        } else if CHANGES_KEY.contains(&name.as_str()) {
            self.forget_lookups(&self.subject(&call.receiver));
        }
    }

    /// Look inside `mac` when its arguments are ordinary expressions, as in `println!` and `assert_eq!`. Returns unit.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.rereads >= MAX_REREADS {
            return self.checked.fill(None);
        }
        self.rereads += 1;
        for argument in macro_arguments(mac) {
            Visit::visit_expr(self, &argument);
        }
        self.rereads -= 1;
    }
}

/// Names and what each of them stands for. An inner name hides an outer one until its scope ends.
#[derive(Default)]
pub(crate) struct ScopedNames<T> {
    current: BTreeMap<String, T>,
    /// Every name defined so far with what it stood for before, so that the end of a scope can undo it.
    hidden: Vec<(String, Option<T>)>,
}

impl<T> ScopedNames<T> {
    /// Returns what `name` stands for at this point, or `None` when nothing defines it.
    pub(crate) fn get(&self, name: &str) -> Option<&T> {
        self.current.get(name)
    }

    /// Let `name` stand for `meaning` until the current scope ends. Returns unit.
    pub(crate) fn define(&mut self, name: String, meaning: T) {
        let before = self.current.insert(name.clone(), meaning);
        self.hidden.push((name, before));
    }

    /// Returns a mark for the start of a scope, which `end_scope` takes back.
    pub(crate) fn start_scope(&self) -> usize {
        self.hidden.len()
    }

    /// Undo every definition since `start`, a mark from `start_scope`. Returns unit.
    pub(crate) fn end_scope(&mut self, start: usize) {
        for (name, before) in self.hidden.drain(start..).rev() {
            match before {
                Some(meaning) => self.current.insert(name, meaning),
                None => self.current.remove(&name),
            };
        }
    }
}

/// Returns true when `text` names `value`: `name` is part of `name.first()` and `map.get(&name)`, but not of `names` or `other.name`.
fn mentions(text: &str, value: &str) -> bool {
    let is_name = |letter: char| letter.is_alphanumeric() || letter == '_';
    !value.is_empty()
        && text.match_indices(value).any(|(start, _)| {
            !text[..start].ends_with(|letter| is_name(letter) || letter == '.')
                && !text[start + value.len()..].starts_with(is_name)
        })
}

/// Returns true when one of `arguments` is a closure with a parameter called `name`, which hides an outer value of that name.
fn has_parameter<'e>(arguments: impl IntoIterator<Item = &'e syn::Expr>, name: &str) -> bool {
    arguments.into_iter().any(|argument| match argument {
        syn::Expr::Closure(closure) => closure
            .inputs
            .iter()
            .any(|input| binding_name(input).as_deref() == Some(name)),
        _ => false,
    })
}

/// List the names of all methods that can change the value they are called on.
///
/// `ast` is the file whose own methods with `&mut self` are added to `TAKES_OUT`.
/// Returns the names, without the types that they belong to.
fn changing_methods(ast: &syn::File) -> BTreeSet<String> {
    struct Methods(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Methods {
        /// Adds the name in `signature` when it takes `&mut self`. Returns unit.
        fn visit_signature(&mut self, signature: &'ast syn::Signature) {
            if signature.receiver().is_some_and(is_mutable_reference) {
                self.0.insert(signature.ident.to_string());
            }
        }
    }
    let mut methods = Methods(TAKES_OUT.iter().map(ToString::to_string).collect());
    methods.visit_file(ast);
    methods.0
}

/// Returns true when `receiver` is `&mut self`.
fn is_mutable_reference(receiver: &syn::Receiver) -> bool {
    matches!(receiver.kind, syn::ReceiverKind::Reference(_, _, Some(_)))
}

/// Returns the names of the parameters in `signature` that are `&mut` references, including `self`.
fn mutable_references(signature: &syn::Signature) -> BTreeSet<String> {
    let names = signature.inputs.iter().filter_map(|input| match input {
        FnArg::Receiver(receiver) => is_mutable_reference(receiver).then(|| "self".to_string()),
        FnArg::Typed(typed) => match &*typed.ty {
            Type::Reference(reference) if reference.mutability.is_some() => {
                binding_name(&typed.pat)
            }
            _ => None,
        },
    });
    names.collect()
}

/// Say which result of its left side already decides an operator, so that its right side does not run.
///
/// Returns false for `&&`, true for `||`, and `None` for any other `operator`.
fn decided_by_left(operator: &syn::BinOp) -> Option<bool> {
    match operator {
        syn::BinOp::And(_) => Some(false),
        syn::BinOp::Or(_) => Some(true),
        _ => None,
    }
}

/// Returns true when `operator` changes its left side, as `+=` does.
fn is_assignment(operator: &syn::BinOp) -> bool {
    use syn::BinOp;
    matches!(
        operator,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}

/// Parse the arguments of the macro call `mac` as comma-separated expressions.
///
/// Returns the arguments, or an empty list when the macro uses its own syntax.
pub(crate) fn macro_arguments(mac: &syn::Macro) -> Vec<syn::Expr> {
    mac.parse_body_with(syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated)
        .map(|arguments| arguments.into_iter().collect())
        .unwrap_or_default()
}

/// Returns whether asking for expr again reads a bound value or a known projection of it.
/// A fresh call to a function or an unknown method can produce a different value each time.
fn is_bound_value(expr: &syn::Expr) -> bool {
    match bare(expr) {
        syn::Expr::Path(_) | syn::Expr::Lit(_) => true,
        syn::Expr::Field(field) => is_bound_value(&field.base),
        syn::Expr::Index(index) => is_bound_value(&index.expr) && is_bound_value(&index.index),
        syn::Expr::MethodCall(call) => {
            [
                "get",
                "first",
                "last",
                "peek",
                "strip_prefix",
                "strip_suffix",
            ]
            .iter()
            .any(|method| call.method == method)
                && is_bound_value(&call.receiver)
                && call.args.iter().all(is_bound_value)
        }
        _ => false,
    }
}

/// Find the value that `expr` reads, so `(&self.path).as_ref()` and `self.path` name the same one.
///
/// Returns `expr` without borrows, dereferences, parentheses and adapters that keep the value.
fn bare(expr: &syn::Expr) -> &syn::Expr {
    const ADAPTERS: &[&str] = &[
        "as_ref",
        "as_mut",
        "as_deref",
        "as_deref_mut",
        "clone",
        "iter",
        "iter_mut",
        "into_iter",
        "chars",
        "bytes",
    ];
    match expr {
        syn::Expr::Reference(borrow) => bare(&borrow.expr),
        syn::Expr::Paren(group) => bare(&group.expr),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => bare(&unary.expr),
        syn::Expr::MethodCall(call)
            if call.args.is_empty() && ADAPTERS.iter().any(|name| call.method == name) =>
        {
            bare(&call.receiver)
        }
        _ => expr,
    }
}

/// Find the byte offsets of `expr` when it reads a value by name, such as `self.items[0].first()`.
///
/// It follows the calls and fields from the last one to the name. Taking the span of `expr` would read all its arguments,
/// again for each call around another.
/// Returns `None` for any other expression, such as a closure, and for more than `MAX_CHAIN` calls and fields.
fn value_range(expr: &syn::Expr) -> Option<Range<usize>> {
    let (mut before, last) = last_step(expr)?;
    let mut first = last;
    for _ in 0..MAX_CHAIN {
        let Some(earlier) = before else {
            return Some(first.byte_range().start..last.byte_range().end);
        };
        (before, first) = last_step(earlier)?;
    }
    None
}

/// Split the last step off `expr`, as `[0]` in `self.items[0]`.
///
/// Returns the expression before that step and the place of the step's end, or no expression when `expr` is a name, a literal or in parentheses.
/// Returns `None` for an expression of any other kind.
fn last_step(expr: &syn::Expr) -> Option<(Option<&syn::Expr>, proc_macro2::Span)> {
    let is_plain = |name: &syn::ExprPath| {
        let mut parts = name.path.segments.iter();
        name.qself.is_none() && parts.all(|part| part.arguments.is_none())
    };
    let step = match expr {
        syn::Expr::MethodCall(call) => (Some(&*call.receiver), call.paren_token.span.close()),
        syn::Expr::Call(call) => (Some(&*call.func), call.paren_token.span.close()),
        syn::Expr::Index(index) => (Some(&*index.expr), index.bracket_token.span.close()),
        syn::Expr::Field(field) => (Some(&*field.base), field.member.span()),
        syn::Expr::Try(tried) => (Some(&*tried.expr), tried.question_token.span()),
        syn::Expr::Await(awaited) => (Some(&*awaited.base), awaited.await_token.span()),
        syn::Expr::Paren(group) => (None, group.paren_token.span.join()),
        syn::Expr::Lit(literal) => (None, literal.lit.span()),
        syn::Expr::Path(name) if is_plain(name) => (None, name.path.span()),
        _ => return None,
    };
    Some(step)
}

/// Returns true when `block` ends by leaving the code after it, with `return`, `break` or `continue`.
fn always_leaves(block: &syn::Block) -> bool {
    matches!(
        block.stmts.last(),
        Some(syn::Stmt::Expr(
            syn::Expr::Return(_) | syn::Expr::Break(_) | syn::Expr::Continue(_),
            _
        ))
    )
}

/// Report whether an `expect` argument explains why the call cannot fail.
///
/// `message` is the argument. A literal needs at least 15 bytes, the length `expect_has_substantive_rationale` asks for on one line.
/// Returns true for such a literal or for a named constant, whose text stands where it is declared.
fn is_explained_by_message(message: &syn::Expr) -> bool {
    match message {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => text.value().trim().len() >= 15,
        syn::Expr::Path(path) => path.path.segments.last().is_some_and(|segment| {
            let name = segment.ident.to_string();
            name.len() > 1 && !name.contains(|letter: char| letter.is_lowercase())
        }),
        _ => false,
    }
}

/// Report whether `call` converts a literal, as `ServerName::try_from("localhost")` and `NonZeroU32::new(8)` do, so every run gives the same result.
///
/// Returns false for any other function, for a computed argument and for a `NonZero` built from zero.
fn is_literal_conversion(call: &syn::ExprCall) -> bool {
    let syn::Expr::Path(function) = &*call.func else {
        return false;
    };
    let mut names = function.path.segments.iter().rev().map(|part| &part.ident);
    let name = names.next().map(ToString::to_string).unwrap_or_default();
    let is_nonzero = names
        .next()
        .is_some_and(|name| name.to_string().starts_with("NonZero"));
    call.args
        .first()
        .is_some_and(|argument| match name.as_str() {
            "try_from" => call.args.len() == 1 && matches!(argument, syn::Expr::Lit(_)),
            "new" => is_nonzero && integer(argument).is_some_and(|number| number > 0),
            _ => false,
        })
}

/// Report whether `expr` is the result of splitting text, as in `path.split('/')`, which always yields at least one piece.
///
/// Returns false for `split_whitespace`, for input split at a byte literal and for `splitn` without a fixed count, because they can yield nothing.
fn is_split(expr: &syn::Expr) -> bool {
    let syn::Expr::MethodCall(call) = expr else {
        return false;
    };
    let first = call.args.first();
    match call.method.to_string().as_str() {
        "split" | "rsplit" => !matches!(
            first,
            Some(syn::Expr::Lit(separator)) if matches!(separator.lit, syn::Lit::Byte(_))
        ),
        "splitn" | "rsplitn" => first.and_then(integer).is_some_and(|count| count > 0),
        _ => false,
    }
}

/// Report whether `expr.try_into()` gives the same result on every run.
///
/// Returns true for a literal and for a slice between literal bounds such as `data[4..8]`, whose length suits the array it becomes.
/// Returns false when a bound is computed or the end is open.
fn is_fixed_input(expr: &syn::Expr) -> bool {
    let syn::Expr::Index(slice) = expr else {
        return matches!(expr, syn::Expr::Lit(_));
    };
    let syn::Expr::Range(range) = &*slice.index else {
        return false;
    };
    let is_literal = |bound: &syn::Expr| integer(bound).is_some();
    range.start.as_deref().is_none_or(is_literal) && range.end.as_deref().is_some_and(is_literal)
}

/// Returns the value of `expr` when it is an integer literal, or `None` for any other expression or a value too large for `usize`.
fn integer(expr: &syn::Expr) -> Option<usize> {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(number),
            ..
        }) => number.base10_parse().ok(),
        _ => None,
    }
}

/// Returns the single name `pattern` binds, with or without a type, or `None` for a pattern that takes a value apart.
pub(crate) fn binding_name(pattern: &syn::Pat) -> Option<String> {
    match pattern {
        syn::Pat::Ident(name) => Some(name.ident.to_string()),
        syn::Pat::Type(typed) => binding_name(&typed.pat),
        _ => None,
    }
}

/// Report whether a type is `String` or `Vec<u8>`, or a reference to one. Writing text to either always succeeds.
///
/// `kind` is the declared type.
/// Returns true for those types, and false for any other, including `Vec` of another element.
fn is_memory_buffer_type(kind: &Type) -> bool {
    match kind {
        Type::Reference(reference) => is_memory_buffer_type(&reference.elem),
        Type::Path(path) => path.path.segments.last().is_some_and(is_growing_buffer),
        _ => false,
    }
}

/// Report whether `name`, as in `String::new()` or `Vec<u8>`, stands for a buffer that grows as needed.
///
/// Returns false for `String<16>` and `Vec<u8, 16>`, which have a fixed size, so writing to them can fail.
fn is_growing_buffer(name: &syn::PathSegment) -> bool {
    match &name.arguments {
        syn::PathArguments::None => name.ident == "String" || name.ident == "Vec",
        syn::PathArguments::AngleBracketed(list) => {
            name.ident == "Vec"
                && list.args.len() == 1
                && matches!(
                    list.args.first(),
                    Some(syn::GenericArgument::Type(Type::Path(element))) if element.path.is_ident("u8")
                )
        }
        syn::PathArguments::Parenthesized(_) => false,
    }
}

/// Report whether an initial value is visibly a new `String` or `Vec`.
///
/// `value` is the expression after `=` in a `let`.
/// Returns true for their constructors, `format!`, `vec![]` and `to_string()`, and false when the type cannot be seen.
fn is_memory_buffer_value(value: &syn::Expr) -> bool {
    match value {
        syn::Expr::Call(call) => match &*call.func {
            syn::Expr::Path(function) => {
                let mut parts = function.path.segments.iter().rev();
                parts.next().is_some_and(|part| {
                    part.ident == "new" || part.ident == "with_capacity" || part.ident == "from"
                }) && parts.next().is_some_and(is_growing_buffer)
            }
            _ => false,
        },
        syn::Expr::Macro(expression) => {
            expression.mac.path.is_ident("format") || expression.mac.path.is_ident("vec")
        }
        syn::Expr::MethodCall(call) => call.method == "to_string",
        _ => false,
    }
}
