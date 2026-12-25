use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// Why a path was excluded from analysis. `config` (project `paths.ignore`) is
/// authoritative in every invocation and is never overridden by explicit paths
/// or `--include-ignored`; non-VCS `default` and `gitignore` decisions are
/// opt-out via `--include-ignored`. See ADR-018 and the family scan-input policy.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub(crate) enum IgnoreSource {
    Config,
    Gitignore,
    Default,
}

impl IgnoreSource {
    /// Maps this ignore source to its lowercase label, the same text the `Serialize` derive writes for it.
    ///
    /// Returns `config` for `Config`, `gitignore` for `Gitignore` and `default` for `Default`; the label is never empty.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Gitignore => "gitignore",
            Self::Default => "default",
        }
    }
}

/// One ignored path with the reason it was skipped. `pattern` carries the exact
/// `paths.ignore` glob for `source: config`, and the matched directory/component
/// for `default`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IgnoredPath {
    pub(crate) path: String,
    pub(crate) source: IgnoreSource,
    pub(crate) pattern: Option<String>,
}

/// Decides which entries the `.ignore` and `.gitignore` files keep out of one walk.
///
/// The walker reads these files itself, but it cannot skip one that may never end: a pipe, a device or a link to one, which Git can store.
/// When a tree holds such a file, gruff matches the other ignore files in the walker's place and by its rules.
pub(crate) struct IgnoreFiles {
    /// Directory the walk starts at. Ignore files above it do not apply.
    pub(crate) root: PathBuf,
    pub(crate) read_by_walker: bool,
    matched_here: bool,
    /// Whether `root` lies in a repository, because `.gitignore` files count only there.
    in_repository: bool,
    met_endless: AtomicBool,
}

impl IgnoreFiles {
    /// Names of the ignore files, the stronger one first.
    const NAMES: [&'static str; 2] = [".ignore", ".gitignore"];

    /// Prepare one walk from `root`. `include_ignored` turns ignore files off, and `matched_here` keeps the walker from opening them.
    ///
    /// Returns the policy for that walk. It has met an endless file already when `root` or a directory above it holds one,
    /// because the walker opens those before it asks about the first entry.
    pub(crate) fn new(root: &Path, include_ignored: bool, matched_here: bool) -> Self {
        let real_root = root.canonicalize();
        let at_or_above_root = |test: fn(&Path) -> bool| {
            real_root
                .as_ref()
                .is_ok_and(|real| real.ancestors().any(test))
        };
        let read_by_walker = !include_ignored && !matched_here;
        Self {
            root: root.to_path_buf(),
            read_by_walker,
            matched_here,
            in_repository: matched_here && at_or_above_root(is_repository),
            met_endless: AtomicBool::new(
                read_by_walker && at_or_above_root(holds_endless_ignore_file),
            ),
        }
    }

    /// Tell whether the walker would have opened an ignore file that may never end, which leaves the walk incomplete.
    ///
    /// Returns true once such a file was met.
    pub(crate) fn met_endless(&self) -> bool {
        self.met_endless.load(Ordering::Relaxed)
    }

    /// Decide whether the walk keeps the entry at `path`, where `is_dir` says that it is a directory.
    ///
    /// Returns false when a rule excludes it, or when the walker would open an ignore file in it that may never end.
    pub(crate) fn admits(&self, path: &Path, is_dir: bool) -> bool {
        // The walker opens the ignore files of a directory as soon as it is kept.
        if self.read_by_walker && is_dir && holds_endless_ignore_file(path) {
            self.met_endless.store(true, Ordering::Relaxed);
            return false;
        }
        !self.matched_here || !self.excludes(path, is_dir)
    }

    /// Match `path` against the regular ignore files from its own directory up to the walk root.
    ///
    /// The closest file that mentions the path decides, and `.ignore` beats `.gitignore`.
    /// A `.gitignore` counts only inside a repository and does not reach into a nested one.
    /// Returns true when a rule excludes the path. `is_dir` lets rules such as `build/` match directories only.
    fn excludes(&self, path: &Path, is_dir: bool) -> bool {
        let directories: Vec<&Path> = path
            .ancestors()
            .skip(1)
            .take_while(|directory| directory.starts_with(&self.root))
            .collect();
        let git_reach = directories
            .iter()
            .position(|directory| is_repository(directory))
            .map(|nearest| nearest + 1)
            .or(self.in_repository.then_some(directories.len()))
            .unwrap_or(0);
        for (name, reach) in Self::NAMES.iter().zip([directories.len(), git_reach]) {
            for rules in directories[..reach]
                .iter()
                .map(|directory| directory.join(name))
                .filter(|rules| rules.is_file())
            {
                match ignore::gitignore::Gitignore::new(rules)
                    .0
                    .matched(path, is_dir)
                {
                    ignore::Match::Ignore(_) => return true,
                    ignore::Match::Whitelist(_) => return false,
                    ignore::Match::None => {}
                }
            }
        }
        false
    }
}

/// Report whether `directory` holds an ignore file that may never end when it is read.
///
/// Returns true for anything but a regular file or a directory. Windows has no such files, so it saves the two lookups.
fn holds_endless_ignore_file(directory: &Path) -> bool {
    cfg!(unix)
        && IgnoreFiles::NAMES.iter().any(|name| {
            fs::metadata(directory.join(name))
                .is_ok_and(|found| !found.is_file() && !found.is_dir())
        })
}

/// Report whether `directory` is the top of a Git or Jujutsu repository, the two kinds the walker knows.
///
/// Returns true when it holds a `.git` or `.jj` entry.
fn is_repository(directory: &Path) -> bool {
    directory.join(".git").exists() || directory.join(".jj").exists()
}
