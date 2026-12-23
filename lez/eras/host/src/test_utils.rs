//! The library of the current era, built from the working tree, for tests to replay it as a past
//! one.

use std::{env, fs, path::Path, process::Command};

use era_core::{CURRENT_ERA, PastEra, abi::ABI_VERSION};

/// The current era as a row of the table of past eras.
pub const CURRENT_ERA_AS_PAST: PastEra = PastEra {
    id: CURRENT_ERA,
    commit: "worktree",
    abi_version: ABI_VERSION,
};

/// Builds `era_lib` from the working tree and installs it in `dir` as the library of
/// [`CURRENT_ERA_AS_PAST`].
///
/// # Panics
/// If the build or the copy fails.
pub fn install_current_era_library(dir: &Path) {
    // Tests run from `<target>/<profile>/deps`.
    let test = env::current_exe().expect("A test has a path");
    let target_dir = test.ancestors().nth(3).expect("A test is in a target");
    let status = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "--locked", "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../lib/Cargo.toml"))
        .arg("--target-dir")
        .arg(target_dir)
        .status()
        .expect("Cargo runs");
    assert!(status.success(), "Building era_lib failed: {status}");

    let built = target_dir.join("debug").join(format!(
        "{}era_lib{}",
        env::consts::DLL_PREFIX,
        env::consts::DLL_SUFFIX
    ));
    fs::copy(&built, dir.join(CURRENT_ERA_AS_PAST.library_file_name()))
        .expect("The library is copied");
}
