//! Builds the libraries of past eras, each from its era's last commit with that commit's own
//! `Cargo.lock` and `rust-toolchain.toml`.
//!
//! A commit comes from a local repository when it has it, and is fetched alone from the source
//! otherwise.

use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context as _, Result, bail, ensure};
use era_core::PastEra;
use serde_json::{Value, json};

#[cfg(test)]
mod tests;

/// Overrides where libraries are installed. An absolute path.
pub const ERAS_DIR_VAR: &str = "LEZ_ERAS_DIR";
/// Overrides where commits missing locally are fetched from: a git URL or path.
pub const SOURCE_VAR: &str = "LEZ_ERAS_SOURCE";

/// Lines of a failed build's log its error shows.
const LOG_TAIL_LINES: usize = 40;

/// The only variables git and the nested build see, when set: where the tools and their homes
/// are, temporary files, and network settings. Anything else could make the build use this
/// build's toolchain, flags or settings instead of the era commit's.
const PASSED_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_DIST_SERVER",
    "RUSTUP_UPDATE_ROOT",
    "TMPDIR",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SSH_AUTH_SOCK",
    "GIT_SSH_COMMAND",
];

/// Prefixes of the cargo network settings, also passed on.
const PASSED_VAR_PREFIXES: &[&str] = &["CARGO_HTTP_", "CARGO_NET_", "CARGO_REGISTRIES_"];

/// Where the nested build's output goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildOutput {
    /// This process's stdout and stderr.
    Shown,
    /// A log file, whose last lines a failed build's error shows.
    Logged,
}

#[derive(Clone, Debug)]
pub struct Builder {
    /// Where libraries are installed, an absolute path. Sources and builds are kept under its
    /// `build` directory.
    pub eras_dir: PathBuf,
    /// A directory of a git repository to take an era commit from when it has it.
    pub local_repo: Option<PathBuf>,
    /// Where other commits are fetched from: a git URL or path.
    pub source: OsString,
    pub output: BuildOutput,
}

impl Builder {
    #[must_use]
    pub fn library_path(&self, era: &PastEra) -> PathBuf {
        self.eras_dir.join(era.library_file_name())
    }

    /// Whether the library of `era` is installed, built from its commit.
    #[must_use]
    pub fn is_built(&self, era: &PastEra) -> bool {
        self.library_path(era).is_file()
    }

    /// Builds and installs the library of `era` unless it is built already, and returns its path.
    /// Installing it removes the era's libraries of other commits.
    pub fn build(&self, era: &PastEra) -> Result<PathBuf> {
        let library = self.library_path(era);
        // Before anything is written, as the directory of a built library may be read-only.
        if self.is_built(era) {
            return Ok(library);
        }

        fs::create_dir_all(&self.eras_dir)
            .with_context(|| format!("Creating {}", self.eras_dir.display()))?;
        // Held until return, so concurrent builds into the same directory take turns.
        let lock_path = self.eras_dir.join(".lock");
        let lock = File::create(&lock_path)
            .with_context(|| format!("Creating {}", lock_path.display()))?;
        lock.lock()?;
        // Another build may have installed it meanwhile.
        if self.is_built(era) {
            return Ok(library);
        }

        let work = self.build_dir().join(format!("era_{}", era.id));
        let source = work.join("source");
        self.export(era.commit, &source)?;
        let built = self.cargo_build(&source, &work)?;
        install(&library, |path| fs::copy(&built, path).map(drop))?;
        self.remove_other_libraries(era)?;
        fs::remove_dir_all(&source)?;
        Ok(library)
    }

    /// Removes the files of the libraries of `era` built from other commits than its own.
    pub(crate) fn remove_other_libraries(&self, era: &PastEra) -> Result<()> {
        let prefix = era.id.library_file_prefix();
        let own = era.library_file_name();
        for entry in fs::read_dir(&self.eras_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let other = name
                .to_str()
                .is_some_and(|name| name.starts_with(&prefix) && name != own);
            if other {
                fs::remove_file(entry.path())
                    .with_context(|| format!("Removing {}", entry.path().display()))?;
            }
        }
        Ok(())
    }

    /// Writes the tree of `commit` to `dest`, replacing what is there.
    pub(crate) fn export(&self, commit: &str, dest: &Path) -> Result<()> {
        let local = self
            .local_repo
            .as_deref()
            .and_then(git_dir)
            .filter(|git_dir| has_commit(git_dir, commit));
        let git_dir = match local {
            Some(git_dir) => git_dir,
            None => self.fetch(commit)?,
        };
        if dest.exists() {
            fs::remove_dir_all(dest)?;
        }
        fs::create_dir_all(dest)?;

        // LFS files stay pointers: no era build reads them, and fetching them needs their server.
        let mut git = git(&git_dir)
            .args([
                "-c",
                "filter.lfs.process=",
                "-c",
                "filter.lfs.smudge=",
                "-c",
                "filter.lfs.required=false",
                "archive",
                "--format=tar",
                commit,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .context("Running git")?;
        let tar = Command::new("tar")
            .arg("-x")
            .arg("-C")
            .arg(dest)
            .stdin(git.stdout.take().context("No git stdout")?)
            .status()
            .context("Running tar")?;
        let archived = git.wait()?;
        ensure!(
            archived.success(),
            "git archive of {commit} failed: {archived}"
        );
        ensure!(tar.success(), "Extracting {commit} failed: {tar}");
        ensure!(
            dest.join("Cargo.toml").is_file(),
            "Commit {commit} has no Cargo.toml"
        );
        Ok(())
    }

    fn build_dir(&self) -> PathBuf {
        self.eras_dir.join("build")
    }

    /// Fetches `commit` alone from the source into a cache repository, and returns its git
    /// directory.
    fn fetch(&self, commit: &str) -> Result<PathBuf> {
        let cache = self.build_dir().join("commits.git");
        if !cache.join("HEAD").is_file() {
            run(command("git")
                .args(["init", "--bare", "--quiet"])
                .arg(&cache))?;
        }
        if !has_commit(&cache, commit) {
            run(git(&cache)
                .args(["fetch", "--quiet", "--depth", "1", "--no-tags"])
                .arg(&self.source)
                .arg(commit))
            .with_context(|| {
                format!(
                    "Fetching commit {commit} from {}",
                    self.source.to_string_lossy()
                )
            })?;
        }
        Ok(cache)
    }

    /// Builds `era_lib` in `source` and returns the built library's path.
    fn cargo_build(&self, source: &Path, work: &Path) -> Result<PathBuf> {
        let target_dir = work.join("target");
        let mut cargo = command("cargo");
        // In `source`, so rustup picks the commit's own toolchain.
        cargo
            .current_dir(source)
            .arg("build")
            .arg("--manifest-path")
            .arg(source.join("Cargo.toml"))
            .args([
                "--release",
                "--locked",
                "--package",
                "era_lib",
                "--features",
                "prove",
                "--target-dir",
            ])
            .arg(&target_dir);

        let log_path = work.join("build.log");
        if self.output == BuildOutput::Logged {
            let log = File::create(&log_path)?;
            cargo.stdout(log.try_clone()?).stderr(log);
        }
        let status = cargo.status().context("Running cargo")?;
        if !status.success() {
            if self.output == BuildOutput::Shown {
                bail!("Building {} failed: {status}", source.display());
            }
            bail!(
                "Building {} failed: {status}\n{}\nFull log: {}",
                source.display(),
                tail(&log_path)?,
                log_path.display()
            );
        }

        Ok(target_dir.join("release").join(format!(
            "{}era_lib{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        )))
    }
}

/// The source a commit missing locally is fetched from: [`SOURCE_VAR`], else this repository.
#[must_use]
pub fn default_source() -> OsString {
    env::var_os(SOURCE_VAR).unwrap_or_else(|| env!("CARGO_PKG_REPOSITORY").into())
}

/// `eras` as JSON, for what can't read the Rust table.
#[must_use]
pub fn eras_json(eras: &[PastEra]) -> String {
    let rows: Vec<_> = eras
        .iter()
        .map(|era| {
            json!({
                "id": era.id.0,
                "commit": era.commit,
                "abi_version": era.abi_version,
            })
        })
        .collect();
    format!("{:#}", Value::from(rows))
}

/// The `eras` directory of the target directory that holds `out_dir`, a build script's
/// `OUT_DIR`. It is outside the profile directories, so every profile shares the libraries.
#[must_use]
pub fn eras_dir_for(out_dir: &Path) -> Option<PathBuf> {
    let build = out_dir
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "build"))?;
    Some(build.parent()?.parent()?.join("eras"))
}

/// `program` with only the variables of this process that [`is_passed_on`].
fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .envs(env::vars_os().filter(|(key, _)| key.to_str().is_some_and(is_passed_on)));
    command
}

fn is_passed_on(key: &str) -> bool {
    PASSED_VARS.contains(&key)
        || PASSED_VAR_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

/// git on the repository whose git directory is `git_dir`, as a whole whatever the directory it
/// runs in.
fn git(git_dir: &Path) -> Command {
    let mut git = command("git");
    git.arg("--git-dir").arg(git_dir);
    git
}

/// The git directory of the repository `dir` is in.
fn git_dir(dir: &Path) -> Option<PathBuf> {
    let output = command("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--absolute-git-dir"])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim_end()))
}

fn has_commit(git_dir: &Path, commit: &str) -> bool {
    git(git_dir)
        .args(["cat-file", "-e", &format!("{commit}^{{commit}}")])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn run(command: &mut Command) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("Running {}", command.get_program().to_string_lossy()))?;
    ensure!(
        output.status.success(),
        "{} failed: {}\n{}",
        command.get_program().to_string_lossy(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim_end()
    );
    Ok(())
}

/// Writes `path` through `write` to a file next to it, then moves it in place, so `path` is never
/// left half written.
fn install(path: &Path, write: impl FnOnce(&Path) -> io::Result<()>) -> Result<()> {
    let partial = with_suffix(path, ".partial");
    write(&partial).with_context(|| format!("Writing {}", partial.display()))?;
    fs::rename(&partial, path).with_context(|| format!("Installing {}", path.display()))?;
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

/// The last lines of the file at `path`.
fn tail(path: &Path) -> Result<String> {
    let lines = BufReader::new(File::open(path)?)
        .lines()
        .collect::<io::Result<Vec<_>>>()?;
    let start = lines.len().saturating_sub(LOG_TAIL_LINES);
    Ok(lines.get(start..).unwrap_or_default().join("\n"))
}
