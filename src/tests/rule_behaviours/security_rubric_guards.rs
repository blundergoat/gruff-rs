//! Check the locations and exemptions of the default timing, JWT and plaintext transport rules.
//!
//! Each fixture becomes the only scanned source file in a temporary project. Gruff parses the text without building the crate.
//! The line assertions keep duplicate findings visible. Each `// fires` marker expects one finding from the rule under test.

use super::*;

const TIMING: &str = "security.timing-safe-comparison";
const JWT: &str = "security.jwt-verify-bypass";
const PLAINTEXT: &str = "security.plaintext-transport-literal";

/// MAC, password-derived and secret-named hash comparisons, with constant-time, public-hash and constant controls,
/// and a module whose own helper shares a MAC helper's name.
const TIMING_FIXTURE: &str = r#"//! Timing fixture.
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
type HmacSha256 = Hmac<Sha256>;
const EXPECTED_TAG: [u8; 4] = [1, 2, 3, 4];

pub fn mac_bytes(key: &[u8], body: &[u8], signature: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    expected.as_slice() == signature // fires
}
pub fn mac_hex(key: &[u8], body: &[u8], header: &str) -> bool {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("key");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes()) != header // fires
}
pub fn mac_index(key: &[u8], body: &[u8], provided: &[u8]) -> bool {
    let mac = Hmac::<Sha256>::new_from_slice(key).unwrap().chain_update(body);
    let tag = mac.finalize().into_bytes();
    tag[..] == provided[..] // fires
}
pub fn mac_base64(key: &[u8], body: &[u8], header: &str) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    STANDARD.encode(mac.finalize().into_bytes()) == header // fires
}
pub fn ring_tag(key: &ring::hmac::Key, body: &[u8], sent: &[u8]) -> bool {
    let tag = ring::hmac::sign(key, body);
    tag.as_ref() == sent // fires
}
fn sign_body(key: &[u8], body: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    mac.finalize().into_bytes().to_vec()
}
fn sign_checked(key: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(body);
    Ok(mac.finalize().into_bytes().to_vec())
}
pub fn via_helpers(key: &[u8], body: &[u8], sent: &[u8]) -> Result<bool, Error> {
    let first = sign_body(key, body) == sent; // fires
    Ok(first && sign_checked(key, body)? == sent) // fires
}
pub fn derived(password: &[u8], salt: &[u8], stored: &[u8]) -> bool {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, 600_000, &mut out);
    out == stored // fires
}
pub fn derived_array(password: &[u8], salt: &[u8], stored: [u8; 32]) -> bool {
    pbkdf2::pbkdf2_hmac_array::<Sha256, 32>(password, salt, 600_000) == stored // fires
}
pub fn hashed_password(password: &str, stored: &str) -> bool {
    format!("{:x}", Sha256::digest(password.as_bytes())) == stored // fires
}
pub fn hashed_signature(data: &[u8], provided: &[u8]) -> bool {
    let signature = Sha256::digest(data);
    signature.as_slice() != provided // fires
}
pub fn ct_output(key: &[u8], body: &[u8], other: CtOutput<HmacSha256>) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    mac.finalize() == other
}
pub fn verified(key: &[u8], body: &[u8], signature: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    mac.verify_slice(signature).is_ok()
}
pub fn subtle_compare(key: &ring::hmac::Key, body: &[u8], signature: &[u8]) -> bool {
    let tag = ring::hmac::sign(key, body);
    bool::from(tag.as_ref().ct_eq(signature))
}
pub fn file_checksum(data: &[u8], expected: &[u8]) -> bool {
    Sha256::digest(data).as_slice() == expected
}
pub fn constant_mac(key: &[u8], body: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    tag[..4] == EXPECTED_TAG && tag.as_slice() != [0u8; 32] && tag.len() == 32
}
pub fn blake3_password(password: &[u8], stored: &blake3::Hash) -> bool {
    blake3::hash(password) == *stored
}
pub fn plain_names(signature: &[u8], expected_signature: &[u8]) -> bool {
    signature == expected_signature
}
pub fn std_hasher(session: &str, session_hash: u64) -> bool {
    let mut hasher = DefaultHasher::new();
    session.hash(&mut hasher);
    hasher.finish() == session_hash
}
pub fn shadowed_mac(key: &ring::hmac::Key, body: &[u8], sent: &[u8]) -> bool {
    let tag = sent.to_vec();
    let matched = {
        let tag = ring::hmac::sign(key, body);
        tag.as_ref() == sent // fires
    };
    matched && tag == sent
}
pub fn compare_before_reassign(key: &ring::hmac::Key, body: &[u8], sent: &[u8]) -> bool {
    let mut tag = ring::hmac::sign(key, body).as_ref().to_vec();
    let matched = tag == sent; // fires
    tag = sent.to_vec();
    matched && tag == sent
}
fn sign_label(key: &[u8], body: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(body);
    mac.finalize().into_bytes().to_vec()
}
pub mod labels {
    fn sign_label(key: &[u8], body: &[u8]) -> Vec<u8> {
        [key, body].concat()
    }
    pub fn same_label(key: &[u8], body: &[u8], shown: &[u8]) -> bool {
        sign_label(key, body) == shown
    }
}
"#;

/// Signature checks turned off and decode-only claims used, with logged, unread, rebound and verified controls,
/// and another type's `parse_unverified`.
const JWT_FIXTURE: &str = r#"//! JWT fixture.
use jsonwebtoken::{dangerous, Algorithm, DecodingKey, TokenData, Validation};

pub fn disabled_method() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.insecure_disable_signature_validation(); // fires
    validation
}
pub fn disabled_field(validation: &mut Validation) {
    validation.validate_signature = false; // fires
}
pub fn unverified_claims(token: &str) -> Result<String, Error> {
    let data = jsonwebtoken::dangerous_insecure_decode::<Claims>(token)?; // fires
    Ok(data.claims.sub)
}
pub fn unverified_destructured(token: &str) -> Option<Claims> {
    let TokenData { claims, .. } = dangerous::insecure_decode::<Claims>(token).ok()?; // fires
    Some(claims)
}
pub fn unverified_returned(token: &str) -> Result<TokenData<Claims>, Error> {
    Ok(jsonwebtoken::dangerous_unsafe_decode::<Claims>(token)?) // fires
}
pub fn unverified_jwt_crate(token: &str) -> String {
    let parsed: Token<Header, Claims, _> = Token::parse_unverified(token).unwrap(); // fires
    parsed.claims().sub.clone()
}
pub fn unverified_let_else(token: &str) -> Option<String> {
    let Ok(data) = dangerous::insecure_decode::<Claims>(token) else { // fires
        return None;
    };
    Some(data.claims.sub)
}
pub fn jwt_compact(token: &UntrustedToken) -> String {
    let claims = token.deserialize_claims_unchecked::<Custom>().unwrap(); // fires
    claims.custom.sub
}
pub fn logged_only(token: &str) {
    let data = jsonwebtoken::dangerous_insecure_decode::<Claims>(token).unwrap();
    tracing::debug!(claims = ?data.claims, "received token");
    println!("{:?}", data.claims.sub);
}
pub fn never_read(token: &str) {
    let _peek = dangerous::insecure_decode::<Claims>(token);
}
pub fn then_verified(token: &str, key: &DecodingKey) -> Result<Claims, Error> {
    let peek = dangerous::insecure_decode::<Claims>(token)?;
    let validation = Validation::new(peek.header.alg);
    Ok(jsonwebtoken::decode::<Claims>(token, key, &validation)?.claims)
}
pub fn header_only(token: &str) -> Result<Header, Error> {
    jsonwebtoken::decode_header(token)
}
pub fn jwt_crate_verified(token: &str, key: &Hmac<Sha256>) -> Result<Claims, Error> {
    let unverified: Token<Header, Claims, _> = Token::parse_unverified(token)?;
    let _ = unverified.header();
    let claims: Claims = token.verify_with_key(key)?;
    Ok(claims)
}
pub fn compact_verified(token: &UntrustedToken, key: &Hs256Key) -> Claims {
    let peek = token.deserialize_claims_unchecked::<Claims>().unwrap();
    let checked = Hs256.validator::<Claims>(key).validate(token).unwrap();
    let _ = peek.custom;
    checked.into_parts().1
}
pub fn base64_payload(payload: &str) -> Vec<u8> {
    base64::decode(payload).unwrap()
}
pub fn unrelated_decode(token: &str) -> String {
    let data = dangerous::insecure_decode::<Claims>(token).unwrap(); // fires
    let _ = codec::decode("input", "encoding", "options");
    data.claims.sub
}
pub fn other_token(token: &str, other: &str, key: &DecodingKey) -> Result<String, Error> {
    let data = dangerous::insecure_decode::<Claims>(token)?; // fires
    let token = other;
    jsonwebtoken::decode::<Claims>(token, key, &Validation::default())?;
    Ok(data.claims.sub)
}
pub fn edited_token(mut token: String, other: &str, key: &DecodingKey) -> Result<String, Error> {
    let data = dangerous::insecure_decode::<Claims>(&token)?; // fires
    token.clear();
    token.push_str(other);
    jsonwebtoken::decode::<Claims>(&token, key, &Validation::default())?;
    Ok(data.claims.sub)
}
pub fn conditional_edit(mut token: String, trim: bool, key: &DecodingKey) -> Result<String, Error> {
    let data = dangerous::insecure_decode::<Claims>(token.as_str())?; // fires
    if trim {
        (&mut token).truncate(10);
    }
    jsonwebtoken::decode::<Claims>(&token, key, &Validation::default())?;
    Ok(data.claims.sub)
}
pub fn same_token(mut token: String, key: &DecodingKey) -> Result<String, Error> {
    token.push_str("suffix");
    let data = dangerous::insecure_decode::<Claims>(&token)?;
    token.reserve(32);
    {
        let mut token = token.clone();
        token.clear();
    }
    jsonwebtoken::decode::<Claims>(token.as_str(), key, &Validation::default())?;
    Ok(data.claims.sub)
}
pub fn unchecked_result(token: &str, key: &DecodingKey) -> String {
    let data = dangerous::insecure_decode::<Claims>(token).unwrap(); // fires
    let _ = jsonwebtoken::decode::<Claims>(token, key, &Validation::default());
    data.claims.sub
}
pub fn use_before_verification(token: &str, key: &DecodingKey) -> Result<(), Error> {
    let data = dangerous::insecure_decode::<Claims>(token)?; // fires
    store(data.claims.sub);
    jsonwebtoken::decode::<Claims>(token, key, &Validation::default())?;
    Ok(())
}
pub fn store_in_initializer(token: &str) -> Result<(), Error> {
    let _ = store(dangerous::insecure_decode::<Claims>(token)?.claims.sub); // fires
    Ok(())
}
pub fn then_verified_owned(token: String, key: &DecodingKey) -> Result<Claims, Error> {
    let peek = dangerous::insecure_decode::<Claims>(token.as_str())?;
    let validation = Validation::new(peek.header.alg);
    Ok(jsonwebtoken::decode::<Claims>(&token, key, &validation)?.claims)
}
pub fn other_parser(input: &[u8]) -> Result<Packet, Error> {
    packet::parse_unverified(input)
}
pub fn logged_then_rebound(token: &str, other: &str) -> usize {
    let data = dangerous::insecure_decode::<Claims>(token).unwrap();
    println!("{:?}", data.claims);
    let data = other.to_string();
    data.len()
}
pub fn used_while_rebinding(token: &str) -> usize {
    let data = dangerous::insecure_decode::<Claims>(token).unwrap(); // fires
    let data = data.claims.sub;
    data.len()
}
"#;

/// Sent requests to remote `http://` hosts, with TLS, local, placeholder, unsent and in-process controls,
/// and a module whose own constant shares a plaintext constant's name.
const PLAINTEXT_FIXTURE: &str = r#"//! Plaintext fixture.
const API: &str = "http://api.example.com/v1";
static FEED: &str = "http://feeds.example.org/rss";

pub async fn sent_at_once(id: u32) {
    let _ = reqwest::get("http://api.example.com/users").await; // fires
    let _ = reqwest::get("http://api.example.com/unpolled");
    reqwest::get("http://api.example.com/unpolled");
    let _ = reqwest::blocking::get(&format!("http://api.example.com/users/{id}")); // fires
    let _ = isahc::get("http://user@api.example.com:8080/x"); // fires
}
pub fn discarded_futures() {
    let client = reqwest::Client::new();
    let _ = client.get(API).send();
    client.execute(client.get(FEED).build().unwrap());
    let builder = reqwest::Client::builder().build().unwrap().post(API);
    builder.send();
    let request = client.get(API);
    let request = request.header("Accept", "text/plain");
    let request = request.timeout(Duration::from_secs(5));
    let _ = request.send();
    let request = client.get(API).build().unwrap();
    let _ = client.execute(request);
    let _ = (client.get(API).send());
    let _ = client.post(API).body(
        reqwest::blocking::get(FEED).unwrap().text().unwrap() // fires
    ).send();
    forward(client.get(API).send()); // fires
    forward(client.execute(client.get(FEED).build().unwrap())); // fires
}
pub fn blocking_results() {
    let client = reqwest::blocking::Client::new();
    let request = client.get(API); // fires
    let request = request.header("Accept", "text/plain");
    let request = request.timeout(Duration::from_secs(5));
    let _ = request.send();
    client.execute(client.get(FEED).build().unwrap()); // fires
    let client = Client::new();
    let _ = client.get(API).send(); // fires
}
pub async fn client_sent(path: &str) -> Result<(), Error> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
    client.get(API).send().await?; // fires
    let url = "http://example.org/feed";
    let request = client.post(url).json(&path); // fires
    request.try_clone().unwrap().send().await?;
    request.send().await?;
    client.execute(client.get(FEED).build()?).await?; // fires
    client.request(Method::GET, "http://example.net/a").send().await?; // fires
    let joined = Url::parse("http://api.example.com/")?.join("items")?;
    client.get(joined).send().await?; // fires
    client.get("http://api.example.com/".to_string() + path).send().await?; // fires
    Ok(())
}
pub fn builder_crates() {
    let _ = ureq::get("http://example.net/a").call(); // fires
    let _ = ureq::request("GET", "http://example.net/b").send_string("x"); // fires
    let agent = ureq::agent();
    let _ = agent.post("http://example.net/c").send_json(1); // fires
    let _ = minreq::get("http://example.net/d").send(); // fires
}
pub async fn quiet_shapes(host: &str) -> Result<(), Error> {
    let client = reqwest::Client::new();
    client.get("https://api.example.com/users").send().await?;
    client.get("http://localhost:8080/health").send().await?;
    client.get("http://127.0.0.1:9000/x").send().await?;
    client.get("http://[::1]:9000/x").send().await?;
    client.get("http://[::]:9000/x").send().await?;
    client.get("http://[fe80::1]:9000/x").send().await?;
    client.get("http://0.0.0.0:8080/x").send().await?;
    client.get("http://169.254.169.254/latest/meta-data").send().await?;
    client.get("http://metadata.google.internal/computeMetadata").send().await?;
    client.get("http://app.localhost/x").send().await?;
    client.get(format!("http://{host}/items")).send().await?;
    client.get(format!("http://{}/items", host)).send().await?;
    client.get("http://".to_string() + host).send().await?;
    let unsent = client.get("http://example.com/never-sent");
    let _ = unsent.try_clone();
    let built = client.get("http://example.com/inspected").build()?;
    let _ = built.url();
    let _ = http::Request::get("http://example.com/in-process").body(());
    let _ = http::Request::builder().uri("http://example.com/in-process").body(());
    let map: HashMap<&str, u32> = HashMap::new();
    let _ = map.get("http://example.com/key");
    let doc = "see http://example.com/docs";
    println!("{doc}");
    Ok(())
}
pub fn url_in_scope() {
    let mut url = "http://api.example.com/first";
    let _ = reqwest::blocking::get(url); // fires
    url = "https://api.example.com/second";
    {
        let url = "http://api.example.com/inner";
        let _ = reqwest::blocking::get(url); // fires
    }
    let _ = reqwest::blocking::get(url);
}
pub fn branch_assignment(flag: bool) {
    let mut url = "http://api.example.com/first";
    if flag {
        url = "https://api.example.com/second";
        let _ = reqwest::blocking::get(url);
    } else {
        let _ = reqwest::blocking::get(url); // fires
    }
    let _ = reqwest::blocking::get(url);
}
pub fn block_constant() {
    let _ = reqwest::blocking::get(URL); // fires
    const URL: &str = "http://api.example.com/items";
}
pub fn join_destination(path: &str) -> Result<(), Error> {
    let tls = Url::parse("https://api.example.com/")?;
    let plaintext = Url::parse("http://api.example.com/")?;
    let loopback = Url::parse("http://localhost/")?;
    let _ = reqwest::blocking::get(tls.join("http://api.example.com/items")?); // fires
    let _ = reqwest::blocking::get(plaintext.join("https://api.example.com/items")?);
    let _ = reqwest::blocking::get(plaintext.join("//localhost/items")?);
    let _ = reqwest::blocking::get(loopback.join("//api.example.com/items")?); // fires
    let _ = reqwest::blocking::get(plaintext.join(path)?);
    Ok(())
}
const LEGACY: &str = "http://legacy.example.com/";
pub mod live {
    const LEGACY: &str = "https://live.example.com/";
    pub fn load() {
        let _ = reqwest::blocking::get(LEGACY);
    }
}
"#;

/// Each rule's shape inside a nested function, a closure, an impl inside a function and a trait default method, and a
/// nested function whose own bindings shadow its parent's, so reading it with the parent's values would misreport.
const NESTED_SCOPE_FIXTURE: &str = r#"//! Nested scope fixture.
pub fn outer(key: &ring::hmac::Key, body: &[u8], sent: &[u8], token: &str) -> bool {
    fn inner(key: &ring::hmac::Key, body: &[u8], sent: &[u8]) -> bool {
        let tag = ring::hmac::sign(key, body);
        tag.as_ref() == sent // fires
    }
    let check = |provided: &[u8]| {
        let tag = ring::hmac::sign(key, body);
        let _ = reqwest::blocking::get("http://example.com/check"); // fires
        tag.as_ref() == provided // fires
    };
    struct Reader;
    impl Reader {
        fn read(token: &str) -> String {
            let data = jsonwebtoken::dangerous_insecure_decode::<Claims>(token).unwrap(); // fires
            data.claims.sub
        }
    }
    inner(key, body, sent) && check(sent) && !Reader::read(token).is_empty()
}
pub fn shadowed(key: &ring::hmac::Key, body: &[u8], token: &str) -> usize {
    let url = "http://outer.example.com/";
    let tag = ring::hmac::sign(key, body);
    let data = jsonwebtoken::dangerous::insecure_decode::<Claims>(token).unwrap(); // fires
    fn inner(sent: &[u8], token: &str, key: &DecodingKey) -> bool {
        let url = "https://inner.example.com/";
        let _ = reqwest::blocking::get(url);
        let _ = jsonwebtoken::decode::<Claims>(token, key, &Validation::default());
        let tag = sent.to_vec();
        tag == sent
    }
    url.len() + tag.as_ref().len() + data.claims.sub.len()
}
pub trait Signed {
    fn check(&self, key: &ring::hmac::Key, body: &[u8], sent: &[u8]) -> bool {
        let tag = ring::hmac::sign(key, body);
        let _ = ureq::get("http://example.com/trait").call(); // fires
        tag.as_ref() == sent // fires
    }
}
"#;

/// Scan `body` as a project's only `src/lib.rs` with no config file, so every rule runs at its default.
///
/// Returns the analysis report; panics when the project cannot be written or analysed.
fn default_scan(body: &str) -> AnalysisReport {
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), body);
    run_project_analysis(
        dir.path(),
        AnalysisOptions {
            paths: vec![PathBuf::from("src/lib.rs")],
            no_config: true,
            no_baseline: true,
            ..default_test_options()
        },
    )
    .expect("analysis succeeds")
}

/// Collect the lines `rule_id` reports in `report`. Keep repeats because the test checks for duplicate findings.
///
/// Returns the sorted line numbers.
fn reported_lines(report: &AnalysisReport, rule_id: &str) -> Vec<usize> {
    let mut lines: Vec<usize> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == rule_id)
        .filter_map(|finding| finding.line)
        .collect();
    lines.sort_unstable();
    lines
}

/// List the 1-based lines of `body` that end in `// fires` and contain `marker`.
///
/// `marker` picks one rule's lines in a fixture that mixes rules; an empty marker picks every marked line.
/// Returns the line numbers in order.
fn marked_lines(body: &str, marker: &str) -> Vec<usize> {
    body.lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// fires") && line.contains(marker))
        .map(|(index, _)| index + 1)
        .collect()
}

/// A computed MAC or password-derived output reports whatever the names say, and a computed hash only beside a
/// secret word; constant-time output types, `verify_slice`, `ct_eq`, public hashes, BLAKE3 and constants stay quiet.
#[test]
pub(crate) fn timing_safe_comparison_reports_secret_digests_only() {
    let _guard = analysis_lock();
    let report = default_scan(TIMING_FIXTURE);
    assert_eq!(
        reported_lines(&report, TIMING),
        marked_lines(TIMING_FIXTURE, ""),
        "timing findings: {:?}",
        report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == TIMING)
            .collect::<Vec<_>>()
    );
}

/// Turning signature checks off always reports; decode-only claims report when used beyond logging in a function that
/// verifies nothing, while logged, unread, later-verified and header-only reads stay quiet.
#[test]
pub(crate) fn jwt_verify_bypass_reports_disabled_and_unverified_claims() {
    let _guard = analysis_lock();
    let report = default_scan(JWT_FIXTURE);
    assert_eq!(
        reported_lines(&report, JWT),
        marked_lines(JWT_FIXTURE, ""),
        "jwt findings: {:?}",
        report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == JWT)
            .collect::<Vec<_>>()
    );
}

/// A sent request to a remote `http://` host reports at its request call, once however often it is sent; TLS, local,
/// placeholder hosts, unsent builders, in-process `http::Request` values and URLs outside requests stay quiet.
#[test]
pub(crate) fn plaintext_transport_reports_sent_remote_http_requests() {
    let _guard = analysis_lock();
    let report = default_scan(PLAINTEXT_FIXTURE);
    assert_eq!(
        reported_lines(&report, PLAINTEXT),
        marked_lines(PLAINTEXT_FIXTURE, ""),
        "plaintext findings: {:?}",
        report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == PLAINTEXT)
            .collect::<Vec<_>>()
    );
}

#[test]
fn request_hunks_match_the_builder_and_each_send_only() {
    let _guard = analysis_lock();
    let report = default_scan(
        r#"pub async fn run() {
    let client = reqwest::Client::new();
    let request = client.get(
        "http://example.org/items"
    );
    let _ = request.try_clone().unwrap().send();
    request.try_clone().unwrap().send().await;
    println!("sending again");
    request.send().await;
}"#,
    );
    let finding = report
        .findings
        .iter()
        .find(|row| row.rule_id == PLAINTEXT)
        .expect("request");
    for line in 3..=9 {
        let mut patch = DiffPatchLineMap::default();
        patch
            .lines_by_file
            .entry(finding.file_path.clone())
            .or_default()
            .insert(line);
        assert_eq!(
            patch_intersects_finding(finding, &patch, &patch.changed_files()),
            !matches!(line, 6 | 8),
            "line {line}"
        );
    }
}

/// Each occurrence reports once from the scope that holds it, read with that scope's own bindings: nested functions,
/// impls inside functions and trait default methods are their own scopes, and a closure belongs to the function that
/// defines it.
#[test]
pub(crate) fn security_rubrics_report_each_nested_occurrence_once() {
    let _guard = analysis_lock();
    let report = default_scan(NESTED_SCOPE_FIXTURE);
    assert_eq!(
        reported_lines(&report, TIMING),
        marked_lines(NESTED_SCOPE_FIXTURE, "==")
    );
    assert_eq!(
        reported_lines(&report, JWT),
        marked_lines(NESTED_SCOPE_FIXTURE, "decode")
    );
    assert_eq!(
        reported_lines(&report, PLAINTEXT),
        marked_lines(NESTED_SCOPE_FIXTURE, "http://")
    );
}
