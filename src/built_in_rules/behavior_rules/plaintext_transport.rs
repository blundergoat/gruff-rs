//! `security.plaintext-transport-literal` reports remote HTTP destinations found at recognised send calls.
//!
//! Calls such as `reqwest::get()` provide a destination directly. For a request builder, the rule follows a send back to its construction.
//! This keeps a builder used only for inspection out of the findings.
//!
//! The destination must have a literal host, including when the URL comes from a constant or a resolvable join.
//! A URL such as `format!("http://{host}/")` leaves the host unknown. Local endpoints and recognised cloud metadata hosts are exempt.

use super::security_scopes::{
    call_path_idents, function_scopes, macro_arguments, macro_name, node_line, repeated_item_names,
    single_ident, LocalValue, ScopeValues,
};
use super::*;
use std::collections::BTreeMap;
use std::net::IpAddr;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Crates whose verb functions count as sends without a separate builder method.
const SENDING_CRATES: &[&str] = &["isahc", "reqwest"];
/// Crates whose verb functions return a request builder that a later `call()` or `send()` sends, such as `ureq::get(url)`.
const BUILDER_CRATES: &[&str] = &["attohttpc", "minreq", "ureq"];
/// Request functions and client methods whose first argument is the URL.
const VERBS: &[&str] = &["delete", "get", "head", "options", "patch", "post", "put"];
/// Methods that send a request builder.
const SEND_METHODS: &[&str] = &[
    "call",
    "send",
    "send_bytes",
    "send_form",
    "send_json",
    "send_string",
];
/// Constructor paths, by their last two names, that build an HTTP client or agent.
const CLIENT_CONSTRUCTORS: &[(&str, &str)] = &[
    ("Agent", "new"),
    ("Agent", "new_with_defaults"),
    ("AgentBuilder", "new"),
    ("Client", "builder"),
    ("Client", "default"),
    ("Client", "new"),
    ("ClientBuilder", "new"),
    ("ureq", "agent"),
];
/// Calls, by their last two names, that read URL text from their first argument.
const URL_READERS: &[(&str, &str)] = &[
    ("String", "from"),
    ("Uri", "from_static"),
    ("Uri", "try_from"),
    ("Url", "parse"),
];
/// Methods that hand back the same URL text in another type.
const URL_PASS_THROUGH_METHODS: &[&str] = &[
    "as_ref",
    "as_str",
    "clone",
    "expect",
    "into",
    "parse",
    "to_owned",
    "to_string",
    "unwrap",
];
/// Prefix that introduces a plaintext HTTP authority.
const HTTP_URL_PREFIX: &str = "http://";
/// Characters that show a host is built from a placeholder rather than written out.
const PLACEHOLDER_CHARACTERS: &[char] = &['%', '{', '}', '$', '<', '>', ' '];
/// Host names that stay on the machine or reach the cloud metadata service on its local link.
const LOCAL_HOST_NAMES: &[&str] = &["localhost", "metadata", "metadata.google.internal"];
/// Each lookup can follow this many local names from send to request, request to client or request to URL.
const MAX_NAME_HOPS: usize = 3;
/// What the finding tells the user to do instead.
const REMEDIATION: &str =
    "Use https:// for remote endpoints; keep http:// for loopback and metadata addresses, \
or for a network path you have confirmed is private and trusted.";

/// Report each sent request in `ast` whose URL is an `http://` literal naming a remote host.
///
/// `file` supplies the displayed path and `ast` is the parsed file.
/// Appends to `findings` and returns unit. Repeated sends of the same request extend its finding through the last send.
pub(crate) fn analyse_plaintext_transport_literal(
    file: &SourceFile,
    ast: &syn::File,
    findings: &mut Vec<Finding>,
) {
    let constants = file_constants(ast);
    for scope in function_scopes(ast) {
        let mut sent_requests = SentRequestCollector {
            reader: UrlReader {
                values: ScopeValues::of(&scope),
                constants: &constants,
            },
            request_spans: BTreeMap::new(),
        };
        sent_requests.visit_block(scope.body);
        for ((line, sink, host), spans) in sent_requests.request_spans {
            let mut finding = plaintext_finding(file, line, &sink, &host);
            finding.end_line = spans
                .iter()
                .map(|span| span.1)
                .max()
                .filter(|&end| end > line);
            if spans.len() > 1 {
                finding.hunk_spans = Some(spans.into_boxed_slice());
            }
            findings.push(finding);
        }
    }
}

/// Collect the string literal each top-level `const` or `static` holds.
///
/// `ast` is the parsed file.
/// Returns the literal text by item name, leaving out items whose value is not one string literal.
/// A name the file declares again, in an inline module or a function body, is left out too: a bare read beside that
/// declaration names it, not the top-level item.
fn file_constants(ast: &syn::File) -> BTreeMap<String, String> {
    let mut constants = BTreeMap::new();
    for item in &ast.items {
        let (name, value) = match item {
            syn::Item::Const(constant) => (&constant.ident, constant.expr.as_ref()),
            syn::Item::Static(item_static) => (&item_static.ident, item_static.expr.as_ref()),
            _ => continue,
        };
        if let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) = value
        {
            constants.insert(name.to_string(), text.value());
        }
    }
    let repeated = repeated_item_names(ast);
    constants.retain(|name, _| !repeated.contains(name));
    constants
}

/// One request call: the line to report, how the call is spelled, and its URL argument.
struct RequestCall<'a> {
    line: usize,
    end: usize,
    sink: String,
    url: &'a syn::Expr,
}

/// Only an explicit async reqwest constructor proves that discarding the send leaves the request unsent.
enum ClientKind {
    AsyncReqwest,
    Other,
}

/// Reads request chains, client receivers and the literal text a URL expression starts with, in one scope.
struct UrlReader<'a> {
    values: ScopeValues<'a>,
    constants: &'a BTreeMap<String, String>,
}

impl<'a> UrlReader<'a> {
    /// Find the request call a sent builder chain starts from, such as `client.get(url)` in `client.get(url).send()`.
    ///
    /// `expr` is the receiver of a send method, or the request `execute()` runs, and `hops` limits how many names are followed.
    /// Returns the verb or `request` call on a client, or a builder crate's verb function; `None` when the chain starts
    /// anywhere else.
    fn request_in_chain(&self, expr: &'a syn::Expr, hops: usize) -> Option<RequestCall<'a>> {
        match expr {
            syn::Expr::Paren(inner) => self.request_in_chain(&inner.expr, hops),
            syn::Expr::Reference(inner) => self.request_in_chain(&inner.expr, hops),
            syn::Expr::Try(inner) => self.request_in_chain(&inner.expr, hops),
            syn::Expr::MethodCall(call) => self
                .client_request(call)
                .or_else(|| self.request_in_chain(&call.receiver, hops)),
            syn::Expr::Call(call) => {
                let idents = call_path_idents(call);
                let url = crate_request_url(&idents, call, BUILDER_CRATES)?;
                Some(RequestCall {
                    line: node_line(call),
                    end: call.span().end().line,
                    sink: idents.join("::"),
                    url,
                })
            }
            syn::Expr::Path(_) if hops > 0 => match self.values.at(expr)? {
                LocalValue::Expression(value) => self.request_in_chain(value, hops - 1),
                _ => None,
            },
            _ => None,
        }
    }

    /// Read a verb or `request` method call on an HTTP client as a request call.
    ///
    /// `call` is the method call.
    /// Returns the request with its URL argument, the first for a verb and the second for `request`; `None` when the
    /// receiver is not a client the scope builds or the method is neither.
    fn client_request(&self, call: &'a syn::ExprMethodCall) -> Option<RequestCall<'a>> {
        let method = call.method.to_string();
        let url = if VERBS.contains(&method.as_str()) {
            call.args.first()
        } else if method == "request" {
            call.args.iter().nth(1)
        } else {
            None
        }?;
        self.client_kind(&call.receiver, MAX_NAME_HOPS)?;
        let sink = match single_ident(&call.receiver) {
            Some(receiver) => format!("{receiver}.{method}"),
            None => format!(".{method}"),
        };
        Some(RequestCall {
            line: node_line(&call.method),
            end: call.span().end().line,
            sink,
            url,
        })
    }

    /// Follow `expr` through method chains and up to `hops` local names to its client constructor.
    ///
    /// Returns the kind of client, or `None` for an unrecognised origin. A bare `Client` could be blocking.
    fn client_kind(&self, expr: &syn::Expr, hops: usize) -> Option<ClientKind> {
        match expr {
            syn::Expr::Paren(inner) => self.client_kind(&inner.expr, hops),
            syn::Expr::Reference(inner) => self.client_kind(&inner.expr, hops),
            syn::Expr::Try(inner) => self.client_kind(&inner.expr, hops),
            syn::Expr::MethodCall(call) => self.client_kind(&call.receiver, hops),
            syn::Expr::Call(call) => {
                let path = call_path_idents(call);
                let [prefix @ .., owner, function] = path.as_slice() else {
                    return None;
                };
                if !CLIENT_CONSTRUCTORS.contains(&(owner.as_str(), function.as_str())) {
                    return None;
                }
                if prefix == ["reqwest"] && matches!(owner.as_str(), "Client" | "ClientBuilder") {
                    Some(ClientKind::AsyncReqwest)
                } else {
                    Some(ClientKind::Other)
                }
            }
            syn::Expr::Path(_) if hops > 0 => match self.values.at(expr)? {
                LocalValue::Expression(value) => self.client_kind(value, hops - 1),
                _ => None,
            },
            _ => None,
        }
    }

    /// Return whether `call` produces a reqwest future that must be polled to send the request.
    /// For `execute`, the receiver is the sending client, even when another client built the argument.
    fn is_async_reqwest_send(&self, call: &syn::ExprMethodCall) -> bool {
        // A send() receiver includes both the builder chain and the client that created it.
        let hops = if call.method == "send" {
            2 * MAX_NAME_HOPS
        } else if call.method == "execute" {
            MAX_NAME_HOPS
        } else {
            return false;
        };
        matches!(
            self.client_kind(&call.receiver, hops),
            Some(ClientKind::AsyncReqwest)
        )
    }

    /// Give the literal text a URL expression starts with.
    ///
    /// `expr` is a URL argument or a value it came from, and `hops` limits how many names are followed.
    /// Returns the literal prefix, with a placeholder for an unknown concatenation suffix, or `None` when the prefix is unknown.
    fn leading_text(&self, expr: &syn::Expr, hops: usize) -> Option<String> {
        match expr {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => Some(text.value()),
            syn::Expr::Paren(inner) => self.leading_text(&inner.expr, hops),
            syn::Expr::Group(inner) => self.leading_text(&inner.expr, hops),
            syn::Expr::Reference(inner) => self.leading_text(&inner.expr, hops),
            syn::Expr::Try(inner) => self.leading_text(&inner.expr, hops),
            syn::Expr::Binary(binary) if matches!(binary.op, syn::BinOp::Add(_)) => {
                self.leading_text(&binary.left, hops).map(|text| text + "{")
            }
            syn::Expr::MethodCall(call) => self.method_text(call, hops),
            syn::Expr::Call(call) => self.call_text(call, hops),
            syn::Expr::Macro(node) if macro_name(&node.mac) == "format" => {
                macro_arguments(&node.mac)
                    .first()
                    .and_then(|template| self.leading_text(template, 0))
            }
            syn::Expr::Path(_) => self.name_text(expr, hops),
            _ => None,
        }
    }

    /// Give the literal URL text a method call's result starts with.
    ///
    /// `call` is the method call and `hops` limits how many names are followed.
    /// Returns the receiver's text for a conversion method or the resolved origin for a known `join` argument.
    fn method_text(&self, call: &syn::ExprMethodCall, hops: usize) -> Option<String> {
        let method = call.method.to_string();
        if URL_PASS_THROUGH_METHODS.contains(&method.as_str()) {
            return self.leading_text(&call.receiver, hops);
        }
        if method != "join" {
            return None;
        }
        let target = self.leading_text(call.args.first()?, hops)?;
        let target = target.trim_matches(|ch: char| ch.is_ascii_control() || ch == ' ');
        if target.contains(['\\', '\t', '\r', '\n']) {
            // URL parsing can normalise these characters before it decides where the authority starts.
            return None;
        }
        if target.starts_with("//") {
            let base = self.leading_text(&call.receiver, hops)?;
            let (scheme, _) = base.split_once("://")?;
            return Some(format!("{scheme}://{}", target.trim_start_matches('/')));
        }
        let first_segment = target.split(['/', '?', '#']).next().unwrap_or_default();
        if first_segment.contains(':') {
            // A URL with a scheme can replace the base authority. Only full literal origins are evidence.
            return target.contains("://").then(|| target.to_string());
        }
        if first_segment.contains(['{', '}']) || target.starts_with("/{") {
            // A placeholder at the start can supply a different scheme or authority.
            return None;
        }
        // A known relative path preserves the base scheme and authority.
        self.leading_text(&call.receiver, hops)
    }

    /// Give the literal URL text a call that parses or wraps its first argument starts with.
    ///
    /// `call` is the call and `hops` limits how many names are followed.
    /// Returns the first argument's text for `Url::parse`, `Uri::from_static`, `Uri::try_from` and `String::from`, else `None`.
    fn call_text(&self, call: &syn::ExprCall, hops: usize) -> Option<String> {
        let idents = call_path_idents(call);
        let reads_url = match idents.as_slice() {
            [.., owner, function] => URL_READERS
                .iter()
                .any(|(reader_owner, reader)| owner == reader_owner && function == reader),
            _ => false,
        };
        if !reads_url {
            return None;
        }
        self.leading_text(call.args.first()?, hops)
    }

    /// Give the literal URL text a name holds.
    ///
    /// `expr` is a path expression and `hops` limits how many more names are followed.
    /// Returns the visible local value's text, or a file constant if the name has no local binding.
    fn name_text(&self, expr: &syn::Expr, hops: usize) -> Option<String> {
        let name = single_ident(expr)?;
        match self.values.at(expr) {
            Some(LocalValue::Expression(value)) if hops > 0 => self.leading_text(value, hops - 1),
            Some(_) => None,
            None => self.constants.get(&name).cloned(),
        }
    }

    /// Give the remote host an `http://` URL expression names, when its literal text says so.
    ///
    /// `url` is the URL argument of a request call.
    /// Returns the lower-case host; `None` for another scheme, a host the literal text does not hold, or a local host.
    fn remote_http_host(&self, url: &syn::Expr) -> Option<String> {
        let text = self.leading_text(url, MAX_NAME_HOPS)?;
        http_literal_host(&text).filter(|host| !is_local_only_host(host))
    }
}

/// Lines occupied by the request expression and its send operations.
type RequestSpans = BTreeMap<(usize, String, String), Vec<(usize, usize)>>;

/// Collects remote HTTP requests that reach a recognised send within the scope.
///
/// The finding starts at the request and includes its last recognised send.
/// This lets a hunk scan report a request when the only changed line is the one that sends it.
struct SentRequestCollector<'a> {
    reader: UrlReader<'a>,
    request_spans: RequestSpans,
}

impl SentRequestCollector<'_> {
    /// Record a request call when its URL names a remote `http://` host.
    ///
    /// `request` is the request call and `send` covers the operation that sends it.
    /// Returns unit.
    fn record(&mut self, request: RequestCall<'_>, send: (usize, usize)) {
        if let Some(host) = self.reader.remote_http_host(request.url) {
            let spans = self
                .request_spans
                .entry((request.line, request.sink, host))
                .or_default();
            if spans.is_empty() {
                spans.push((request.line, request.end));
            }
            if send != (request.line, request.end) {
                spans.push(send);
            }
        }
    }
}

impl<'a> Visit<'a> for SentRequestCollector<'a> {
    /// An immediately discarded reqwest future never sends a request. Keep awaited and forwarded calls.
    /// Visits the arguments of a discarded call in `statement` and returns unit.
    fn visit_stmt(&mut self, statement: &'a syn::Stmt) {
        let mut discarded = match statement {
            syn::Stmt::Expr(expr, Some(_)) => Some(expr),
            syn::Stmt::Local(local) if matches!(local.pat, syn::Pat::Wild(_)) => {
                local.init.as_ref().map(|init| init.expr.as_ref())
            }
            _ => None,
        };
        while let Some(syn::Expr::Paren(paren)) = discarded {
            discarded = Some(&paren.expr);
        }
        // Skip only the discarded call itself. Its receiver and arguments may contain real sends.
        match discarded {
            Some(syn::Expr::Call(call)) if call_path_idents(call) == ["reqwest", "get"] => {
                syn::visit::visit_expr_call(self, call);
            }
            Some(syn::Expr::MethodCall(call)) if self.reader.is_async_reqwest_send(call) => {
                syn::visit::visit_expr_method_call(self, call);
            }
            _ => syn::visit::visit_stmt(self, statement),
        }
    }

    /// Leaves nested items to their own scopes.
    ///
    /// `_item` is the nested item, which is not read.
    /// Returns unit.
    fn visit_item(&mut self, _item: &'a syn::Item) {}

    /// Records direct request functions such as `reqwest::get(url)`, without looking for a separate builder send.
    ///
    /// `call` is the call expression.
    /// Returns unit.
    fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
        let idents = call_path_idents(call);
        if let Some(url) = crate_request_url(&idents, call, SENDING_CRATES) {
            self.record(
                RequestCall {
                    line: node_line(call),
                    end: call.span().end().line,
                    sink: idents.join("::"),
                    url,
                },
                (node_line(call), call.span().end().line),
            );
        }
        syn::visit::visit_expr_call(self, call);
    }

    /// Records the request a send method sends, or the built request `execute()` runs, then reads inside the call.
    ///
    /// `call` is the method call.
    /// Returns unit.
    fn visit_expr_method_call(&mut self, call: &'a syn::ExprMethodCall) {
        let method = call.method.to_string();
        let sent = if SEND_METHODS.contains(&method.as_str()) {
            Some(call.receiver.as_ref())
        } else if method == "execute" {
            call.args.first()
        } else {
            None
        };
        if let Some(request) =
            sent.and_then(|chain| self.reader.request_in_chain(chain, MAX_NAME_HOPS))
        {
            self.record(request, (node_line(&call.method), call.span().end().line));
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// Pick the URL argument of an HTTP crate's request function, such as `ureq::get(url)` or `ureq::request("GET", url)`.
///
/// `idents` are the call path's names, `call` is the call, and `crates` are the crates whose functions are read.
/// Returns the first argument of a verb function or the second of `request`; `None` for any other call.
fn crate_request_url<'c>(
    idents: &[String],
    call: &'c syn::ExprCall,
    crates: &[&str],
) -> Option<&'c syn::Expr> {
    if !crates.contains(&idents.first()?.as_str()) {
        return None;
    }
    let last = idents.last()?.as_str();
    if VERBS.contains(&last) {
        call.args.first()
    } else if last == "request" {
        call.args.iter().nth(1)
    } else {
        None
    }
}

/// Give the host written in `http://` URL text, without user information or port.
///
/// `text` is the literal text the URL starts with.
/// Returns the lower-case host; `None` for another scheme, an empty host, or a host built from a placeholder.
fn http_literal_host(text: &str) -> Option<String> {
    let scheme = text.get(..HTTP_URL_PREFIX.len())?;
    if !scheme.eq_ignore_ascii_case(HTTP_URL_PREFIX) {
        return None;
    }
    let authority = text[HTTP_URL_PREFIX.len()..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host.rsplit_once(':').map_or(host, |(name, _port)| name),
    };
    if host.is_empty() || host.contains(PLACEHOLDER_CHARACTERS) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Say whether a request to a host stays on the machine or its local link.
///
/// `host` is a lower-case host.
/// Returns true for loopback, unspecified or link-local addresses, localhost names and known cloud metadata hosts.
fn is_local_only_host(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            address.is_loopback() || address.is_unspecified() || address.is_link_local()
        }
        Ok(IpAddr::V6(address)) => {
            address.is_loopback() || address.is_unspecified() || address.is_unicast_link_local()
        }
        Err(_) => LOCAL_HOST_NAMES.contains(&host) || host.ends_with(".localhost"),
    }
}

/// Build the finding for one plaintext request to a remote host.
///
/// `file` supplies the displayed path, `line` is the request call's line, `sink` spells the call and `host` is the
/// remote host the URL names.
/// Returns the `security.plaintext-transport-literal` finding with the sink and host in its metadata.
fn plaintext_finding(file: &SourceFile, line: usize, sink: &str, host: &str) -> Finding {
    Finding::new(FindingDescriptor {
        rule_id: "security.plaintext-transport-literal".to_string(),
        message: format!(
            "`{sink}(...)` sends a request to http://{host} without TLS, so anyone on the network path can read or change it."
        ),
        file_path: file.display_path.clone(),
        line: Some(line),
        severity: Severity::Warning,
        pillar: Pillar::Security,
        confidence: Confidence::Medium,
        symbol: None,
        remediation: Some(REMEDIATION.to_string()),
        metadata: json!({ "host": host, "sink": sink }),
    })
}
