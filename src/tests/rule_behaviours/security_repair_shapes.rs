//! Shapes measured on the Rust calibration corpus for the repaired security rules.
//! Each wrong shape a reviewer recorded gets a quiet case and each right shape a firing case, so a later
//! change that reopens a measured false positive, or silences a measured true one, fails here first.
//! The rules run with the default config, which also proves they are on by default.

use super::*;

/// Analyse one library source with the default config and collect the lines one rule reports.
///
/// `source` becomes `src/lib.rs` in a fresh project and `rule_id` is the rule whose findings are kept.
/// Returns the reported lines in report order; panics when the analysis fails.
fn reported_lines(source: &str, rule_id: &str) -> Vec<usize> {
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), source);
    let report = analyse_project_paths(dir.path(), vec![PathBuf::from(".")]);
    report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == rule_id)
        .filter_map(|finding| finding.line)
        .collect()
}

/// Number the lines of `source` that end with the `// reports` marker, counting from one.
///
/// Returns those line numbers in ascending order.
fn marked_lines(source: &str) -> Vec<usize> {
    source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim_end().ends_with("// reports"))
        .map(|(index, _)| index + 1)
        .collect()
}

/// Fixed programs given fixed, derived or validated arguments stay quiet: a field joined to a path, an enum's own
/// name, literal arguments beside a chosen working directory, a value a validator returned, a lock guard's entries,
/// a program bound to a literal or named by a constant, a numeric parameter, and a port the function looked up.
/// A literal `-c` or `/c` is an ordinary flag to a fixed program that is not a shell, such as `gcc`, `git` or `cl.exe`.
#[test]
pub(crate) fn process_command_stays_quiet_on_fixed_programs_with_derived_or_validated_arguments() {
    let _guard = analysis_lock();
    let source = r#"use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

const PYTHON: &str = "python3";

/// A build profile.
pub enum Profile {
    Release,
    Debug,
}

impl Profile {
    /// The profile's Cargo name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Profile::Release => "release",
            Profile::Debug => "dev",
        }
    }
}

/// One compile test with its own directory and profile.
pub struct CompileTest {
    dir: PathBuf,
    profile: Profile,
}

impl CompileTest {
    /// Build the test's own manifest with its own profile.
    pub fn build(&self) -> bool {
        Command::new("cargo")
            .arg("build")
            .arg("--manifest-path")
            .arg(self.dir.join("Cargo.toml"))
            .arg("--profile")
            .arg(self.profile.as_str())
            .status()
            .is_ok()
    }
}

/// Build a baseline project in a directory named after the profile.
pub fn baseline(parent: &Path, profile: Profile) -> bool {
    let dir = parent.join(profile.as_str());
    Command::new("cargo")
        .arg("--manifest-path")
        .arg(dir.join("Cargo.toml"))
        .arg(profile.as_str())
        .status()
        .is_ok()
}

/// Read the revision of a chosen checkout with fixed arguments.
pub fn revision(checkout: &Path) -> bool {
    Command::new("git")
        .current_dir(checkout)
        .args(["rev-parse", "--short=10", "HEAD"])
        .output()
        .is_ok()
}

/// Format each generated file under the output directory.
pub fn format_generated(dir: &Path, names: &[String]) {
    for name in names {
        let _ = Command::new("rustfmt").arg(dir.join(name)).status();
    }
}

/// A benchmark against a route of a server the function starts.
pub struct Bench {
    path: Option<&'static str>,
}

impl Bench {
    /// Load-test the local server.
    pub fn run(&self) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cmd = Command::new("rewrk");
        cmd.arg("--host");
        cmd.arg(format!("http://{addr}{}", self.path.unwrap_or("")));
        let _ = cmd.status();
    }
}

/// Terminate an instance whose name passed validation.
pub fn terminate(distro: Option<String>) {
    if let Some(name) = distro {
        if let Ok(safe) = validate_instance_name(&name) {
            let _ = Command::new("wsl").args(["--terminate", &safe]).output();
        }
    }
}

/// Check Docker inside a validated instance as a validated user.
pub fn docker_status(instance_name: String, user: String) -> Result<bool, String> {
    let name = validate_instance_name(&instance_name)?;
    let user = validate_username(&user)?;
    Ok(Command::new("wsl.exe")
        .args(["-d", &name, "-u", &user, "--", "docker", "info"])
        .output()
        .is_ok())
}

/// Open a terminal and an editor on a validated name that shadows the caller's.
pub fn open_instance(instance_name: String) -> Result<(), String> {
    let instance_name = validate_instance_name(&instance_name)?;
    Command::new("wt.exe")
        .args(["-p", "Windows PowerShell", "wsl.exe", "-d", &instance_name])
        .spawn()
        .map_err(|error| error.to_string())?;
    Command::new("code")
        .args(["--remote", &format!("wsl+{}", instance_name), "/home"])
        .spawn()
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// A tunnel process the registry started.
pub struct Tunnel {
    pid: u32,
}

/// Stop every tunnel the registry recorded.
pub fn stop_tunnels(registry: &Mutex<HashMap<String, Tunnel>>) {
    let tunnels = match registry.lock() {
        Ok(tunnels) => tunnels,
        Err(poisoned) => poisoned.into_inner(),
    };
    for (_id, tunnel) in tunnels.iter() {
        let _ = Command::new("taskkill")
            .args(["/PID", &tunnel.pid.to_string(), "/F", "/T"])
            .output();
    }
}

/// Report the installed plugin's version.
pub fn plugin_version() -> bool {
    let plugin_path = r"C:\Program Files\Plugin\bin\plugin.exe";
    Command::new(plugin_path).args(["--version"]).output().is_ok()
}

/// Serve the generated pages on a numeric port.
pub fn serve(port: u16) {
    let _ = Command::new(PYTHON)
        .args(["-m", "http.server", port.to_string().as_str()])
        .current_dir("util/gh-pages")
        .spawn();
}

/// Run the checker from the repository root with fixed arguments.
pub fn run_checker() -> bool {
    let args = ["run", "--manifest-path", "./lintcheck/Cargo.toml", "--", "--crates-toml", "lintcheck/sources.toml"];
    Command::new("cargo").args(args).current_dir("..").status().is_ok()
}

/// Connect the OpenSSL client to the server this function started.
pub fn openssl_client() -> bool {
    let listener = TcpListener::bind("[::]:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    Command::new("openssl")
        .arg("s_client")
        .arg("-connect")
        .arg(format!("[::]:{port:?}"))
        .output()
        .is_ok()
}

/// Compile one object file with a fixed compiler.
pub fn compile_object() -> bool {
    Command::new("gcc").args(["-c", "file.c"]).status().is_ok()
}

/// Read the status with one fixed Git setting.
pub fn git_status() -> bool {
    Command::new("git").args(["-c", "core.autocrlf=false", "status"]).status().is_ok()
}

/// Compile one object file with the fixed Windows compiler.
pub fn compile_object_on_windows() -> bool {
    Command::new("cl.exe").args(["/c", "file.c"]).status().is_ok()
}

fn validate_instance_name(name: &str) -> Result<String, String> {
    Ok(name.to_string())
}

fn validate_username(name: &str) -> Result<String, String> {
    Ok(name.to_string())
}
"#;
    assert_eq!(
        reported_lines(source, "security.process-command"),
        Vec::<usize>::new(),
        "fixed programs with derived, validated or numeric arguments should stay quiet"
    );
}

/// A shell interpreter, a program the caller or the environment chose, and arguments the caller chose all report:
/// a parameter, a parameter's field, a parameter inside `vec!`, a value built from a parameter and pushed or extended
/// into an argument vector, and the process's own arguments. A shell reports even when its arguments passed validation.
#[test]
pub(crate) fn process_command_reports_shells_and_caller_chosen_programs_or_arguments() {
    let _guard = analysis_lock();
    let source = r#"use std::env;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

/// A configured post-processing step.
pub struct PostProcess {
    command: String,
}

/// Run the configured step through a shell.
pub fn post_process(config: &PostProcess, working_directory: &Path) -> bool {
    Command::new("/bin/sh").arg("-c").arg(&config.command).current_dir(working_directory).status().is_ok() // reports
}

/// Start a shell named by a local binding.
pub fn run_local_shell() -> bool {
    let shell = "/bin/sh";
    Command::new(shell).status().is_ok() // reports
}

/// Print a caller's label.
pub fn print_label(untrusted_label: impl AsRef<OsStr>, working_directory: &Path) -> bool {
    Command::new("/bin/echo").arg(untrusted_label).current_dir(working_directory).status().is_ok() // reports
}

/// Run a caller's template through a shell.
pub fn run_template(template: &str, artifact_name: &str) -> bool {
    let command = format!("{template} {artifact_name}");
    Command::new("sh").arg("-c").arg(command).output().is_ok() // reports
}

/// Export a caller's path through a shell.
pub fn export(path: &str) -> bool {
    Command::new("sh").arg("-c").arg(format!("tar -cf /tmp/export.tar {path}")).output().is_ok() // reports
}

/// Print a caller's value as one argument.
pub fn print_value(untrusted: &str) -> bool {
    Command::new("printf").arg("%s").arg(untrusted).output().is_ok() // reports
}

/// Print a caller's label passed inside a vector.
pub fn print_label_vector(untrusted_label: &str) -> bool {
    Command::new("/bin/echo").args(vec![untrusted_label]).status().is_ok() // reports
}

/// Settings that name a program and its arguments.
pub struct Settings {
    fixed_program: String,
    fixed_args: Vec<String>,
}

/// A runner that holds its settings.
pub struct Runner {
    config: Settings,
    source_distro: String,
}

impl Runner {
    /// Run the configured program on an artifact.
    pub fn run_fixed(&self, artifact_name: &str) -> bool {
        Command::new(&self.config.fixed_program).args(&self.config.fixed_args).arg(artifact_name).output().is_ok() // reports
    }

    /// Remove the source distribution the run installed.
    pub fn cleanup(&self) -> bool {
        let source = &self.source_distro;
        Command::new("wsl").args(["--unregister", source]).output().is_ok() // reports
    }
}

/// A configured shell.
pub struct Shell {
    program: String,
    args: Vec<String>,
}

/// Start the configured shell.
pub fn spawn_shell(shell: &Shell) -> bool {
    let mut cmd = Command::new(&shell.program); // reports
    cmd.args(shell.args.as_slice());
    cmd.spawn().is_ok()
}

/// Start the pager a caller named once it resolves.
pub fn start_pager(pager: &str) -> bool {
    let resolved_path = match resolve_binary(pager) {
        Ok(path) => path,
        Err(_) => return false,
    };
    Command::new(resolved_path).spawn().is_ok() // reports
}

/// Fall back to the command interpreter on a validated name.
pub fn open_with_cmd(instance_name: String) -> Result<(), String> {
    let instance_name = validate_instance_name(&instance_name)?;
    Command::new("cmd.exe").args(["/c", "start", "wsl.exe", "-d", &instance_name]).spawn().map_err(|error| error.to_string())?; // reports
    Ok(())
}

/// Open a tunnel to a caller's target.
pub fn open_tunnel(target: &str, port: u16) -> bool {
    let mut args = vec!["ssm".to_string(), "start-session".to_string(), "--target".to_string()];
    args.push(target.to_string());
    args.push(port.to_string());
    Command::new("aws").args(&args).spawn().is_ok() // reports
}

/// Open a terminal running a shell in a caller's directory.
pub fn open_in_directory(directory: &str) -> bool {
    let bash_cmd = format!("cd {directory} && exec bash");
    let mut args = vec!["-w".to_string(), "0".to_string()];
    args.extend(["-lc".to_string(), bash_cmd]);
    Command::new("wt.exe").args(&args).spawn().is_ok() // reports
}

/// Run the driver the environment names.
pub fn run_driver() -> bool {
    Command::new(env::var("CLIPPY_DRIVER").expect("missing env CLIPPY_DRIVER")).output().is_ok() // reports
}

/// Hand the remaining process arguments to the compiler.
pub fn fall_back_to_rustc() -> bool {
    Command::new("rustc").args(env::args_os().skip(2)).status().is_ok() // reports
}

/// Read metadata with the Cargo the build environment named.
pub fn metadata(manifest_dir: &Path) -> bool {
    let cargo = crate::env("CARGO").unwrap();
    Command::new(cargo).args(["metadata", "--format-version=1", "--no-deps"]).current_dir(manifest_dir).output().is_ok() // reports
}

fn validate_instance_name(name: &str) -> Result<String, String> {
    Ok(name.to_string())
}

fn resolve_binary(name: &str) -> Result<String, String> {
    Ok(name.to_string())
}
"#;
    assert_eq!(
        reported_lines(source, "security.process-command"),
        marked_lines(source),
        "every shell, caller-chosen program and caller-chosen argument should report"
    );
}

/// A request URL stays quiet when the function only builds the request for an in-process router or extractor, or
/// when an earlier line passed it to a `validate` call; a caller's URL sent through a client or `send_request` reports.
#[test]
pub(crate) fn ssrf_candidate_separates_sent_requests_from_in_process_and_validated_ones() {
    let _guard = analysis_lock();
    let source = r#"use axum::body::Body;
use axum::http::{Method, Request};

/// Check a router's answer to a request built in process.
pub async fn call_route(app: &Router, uri: &str) -> String {
    let response = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    format!("{response:?}")
}

/// Read a form from a request built in process.
pub async fn check_query(uri: &str) {
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
    let _ = RawForm::from_request(req, &()).await;
}

/// A fetcher with a destination policy and two clients.
pub struct Fetcher {
    policy: Policy,
    fixed_client: Client,
    http_client: Client,
}

impl Fetcher {
    /// Fetch a URL the policy accepted.
    pub async fn fetch_fixed(&self, raw_url: &str) -> Result<Response, FetchError> {
        let url = Url::parse(raw_url)?;
        self.policy.validate(&url)?;
        let response = self.fixed_client.get(url).send().await?;
        Ok(response)
    }

    /// Fetch whatever URL the caller names.
    pub async fn fetch_url(&self, raw_url: &str) -> Result<Response, FetchError> {
        let response = self.http_client.get(raw_url).send().await?; // reports
        Ok(response)
    }

    /// Fetch a URL after validating a different value.
    pub async fn fetch_with_checked_label(&self, raw_url: &str, label: &str) -> Result<Response, FetchError> {
        self.policy.validate(label)?; // The label and raw_url are independent.
        let response = self.http_client.get(raw_url).send().await?; // reports
        Ok(response)
    }
}

/// Send a request to the URI a caller names.
pub async fn forward(sender: &mut SendRequest, uri: &str) {
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap(); // reports
    let _ = sender.send_request(req).await;
}
"#;
    assert_eq!(
        reported_lines(source, "security.ssrf-candidate"),
        marked_lines(source),
        "only requests the function sends to an unvalidated caller URL should report"
    );
}

/// A workflow-level `contents: write` stays quiet when every job passes the GitHub token, as a release workflow's
/// jobs each need it; the same jobs under extra workflow-level write scopes, or a job that never uses the token, report.
#[test]
pub(crate) fn broad_permissions_allow_a_contents_grant_every_job_uses() {
    let _guard = analysis_lock();
    let dir = tempdir().expect("tempdir");
    baseline_with_lib(dir.path(), "/// Probe.\npub fn entry() {}\n");
    let jobs = "jobs:\n  create-release:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh release create \"$GITHUB_REF_NAME\"\n        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n  build:\n    runs-on: ubuntu-latest\n    env:\n      GITHUB_TOKEN: ${{ github.token }}\n    steps:\n      - run: gh release upload \"$GITHUB_REF_NAME\" target/app\n";
    let workflows = [
        ("contents-used-by-every-job", format!("name: release\non: push\npermissions:\n  contents: write\n{jobs}")),
        ("extra-write-scopes", format!("name: release\non: push\npermissions:\n  contents: write\n  id-token: write\n  attestations: write\n{jobs}")),
        ("job-without-token", "name: release\non: push\npermissions:\n  contents: write\njobs:\n  create-release:\n    steps:\n      - run: gh release create v1\n        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n  test:\n    name: Tests for code that mentions github.token\n    steps:\n      - run: cargo test\n".to_string()),
    ];
    for (name, source) in &workflows {
        fs::create_dir_all(dir.path().join(".github/workflows")).expect("workflow dir");
        fs::write(
            dir.path().join(format!(".github/workflows/{name}.yml")),
            source,
        )
        .expect("workflow write");
    }
    let report = analyse_project_paths(dir.path(), vec![PathBuf::from(".")]);
    let mut reported: Vec<&str> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "security.github-actions-broad-permissions")
        .map(|finding| finding.file_path.as_str())
        .collect();
    reported.sort_unstable();
    assert_eq!(
        reported,
        vec![
            ".github/workflows/extra-write-scopes.yml",
            ".github/workflows/job-without-token.yml",
        ],
        "only the extra scopes and the job that never uses the token should report"
    );
}

/// Actions of the GitHub owner that `Cargo.toml` names are first-party in any letter case, as `max-sixty/tend` is in worktrunk.
/// Every other owner stays third-party, and without a GitHub address no owner is known to be the project's own.
#[test]
pub(crate) fn unpinned_action_allows_the_projects_own_owner() {
    let _guard = analysis_lock();
    for (manifest, third_party) in [
        ("[package]\nname = \"tool\"\nrepository = \"https://github.com/acme/tool\"\n", 1),
        ("[package]\nname = \"tool\"\nrepository = \"https://example.org/https://github.com/acme/tool\"\n", 2),
        ("[package]\nname = \"tool\"\nrepository.workspace = true\n[workspace.package]\nrepository = \"https://github.com/acme/tool\"\n", 1),
        ("[package]\nname = \"tool\"\nrepository = \"https://gitlab.com/acme/tool\"\n", 2),
        ("[package]\nname = \"tool\"\n", 2),
    ] {
        let dir = tempdir().expect("tempdir");
        baseline_with_lib(dir.path(), "/// Probe.\npub fn entry() {}\n");
        fs::write(dir.path().join("Cargo.toml"), manifest).expect("manifest write");
        fs::create_dir_all(dir.path().join(".github/workflows")).expect("workflow dir");
        fs::write(
            dir.path().join(".github/workflows/ci.yml"),
            "name: ci\non: push\njobs:\n  build:\n    steps:\n      - uses: Acme/shared@v1\n      - uses: acme-tools/setup@v1\n",
        )
        .expect("workflow write");
        let report = analyse_project_paths(dir.path(), vec![PathBuf::from(".")]);
        let reported = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "security.github-actions-unpinned-action");
        assert_eq!(reported.count(), third_party, "{manifest}");
    }
}
