//! The library of the current era, built from the working tree, for tests to replay it as a past
//! one.

use std::{env, fs, path::Path, process::Command, sync::LazyLock};

use era_core::{CURRENT_ERA, PastEra, abi::ABI_VERSION};

use crate::{PastBlock, PastEras};

/// The current era as a row of the table of past eras.
pub const CURRENT_ERA_AS_PAST: PastEra = PastEra {
    id: CURRENT_ERA,
    commit: "worktree",
    abi_version: ABI_VERSION,
};

/// The current era as the only past one, its library built once per process.
///
/// # Panics
/// If the library does not build or load.
#[must_use]
pub fn current_era_as_past() -> &'static PastEras {
    static PAST_ERAS: LazyLock<PastEras> = LazyLock::new(|| {
        let dir = tempfile::tempdir().expect("A temporary directory is made");
        install_current_era_library(dir.path());
        PastEras::load(dir.path(), &[CURRENT_ERA_AS_PAST]).expect("The library loads")
    });
    &PAST_ERAS
}

/// `encoded`, a block of the current era, as one of [`current_era_as_past`].
///
/// # Panics
/// If `encoded` is not a block.
#[must_use]
pub fn read_as_past(encoded: Vec<u8>) -> PastBlock {
    current_era_as_past()
        .get(CURRENT_ERA)
        .expect("The current era is loaded")
        .read_block(encoded)
        .expect("The block decodes")
}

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
