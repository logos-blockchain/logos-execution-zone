use std::{path::Path, process::Command};

use era_core::{EraId, PAST_ERAS, PastEra};

use super::*;

#[test]
fn nested_commands_see_only_the_tools_homes_and_network_settings() {
    for passed in [
        "PATH",
        "HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "CARGO_NET_OFFLINE",
        "CARGO_HTTP_PROXY",
        "https_proxy",
    ] {
        assert!(is_passed_on(passed), "{passed}");
    }
    for dropped in [
        "CARGO",
        "CARGO_MANIFEST_DIR",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTUP_TOOLCHAIN",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "LD_LIBRARY_PATH",
        "HOST_CC",
        "DEP_RISC0_SYS_ROOT",
        "OUT_DIR",
        "GIT_DIR",
        "RISC0_SKIP_BUILD",
    ] {
        assert!(!is_passed_on(dropped), "{dropped}");
    }

    let output = command("env").output().unwrap();
    let vars = String::from_utf8(output.stdout).unwrap();
    assert!(vars.lines().any(|var| var.starts_with("PATH=")), "{vars}");
    assert!(
        !vars
            .lines()
            .any(|var| var.starts_with("CARGO_MANIFEST_DIR=")),
        "{vars}"
    );
}

#[test]
fn the_eras_are_listed_with_their_ids_commits_and_abis() {
    let listed: Value = serde_json::from_str(&eras_json(&[era("abc")])).unwrap();
    assert_eq!(
        listed,
        json!([{ "id": 0, "commit": "abc", "abi_version": era_core::abi::ABI_VERSION }])
    );
}

#[test]
fn the_committed_list_is_up_to_date() {
    assert_eq!(
        include_str!("../../past_eras.json").trim_end(),
        eras_json(PAST_ERAS),
        "Run `cargo run -p era_builder -- --list > lez/eras/past_eras.json`"
    );
}

#[test]
fn the_eras_dir_is_shared_by_every_profile() {
    assert_eq!(
        eras_dir_for(Path::new("/w/target/debug/build/era_host-1/out")),
        Some(PathBuf::from("/w/target/eras"))
    );
    assert_eq!(
        eras_dir_for(Path::new(
            "/w/target/x86_64-unknown-linux-gnu/release/build/era_host-1/out"
        )),
        Some(PathBuf::from("/w/target/x86_64-unknown-linux-gnu/eras"))
    );
    assert_eq!(eras_dir_for(Path::new("/w/out")), None);
}

#[test]
fn a_library_counts_as_built_only_for_its_commit() {
    let dir = tempfile::tempdir().unwrap();
    let builder = builder(dir.path(), None);
    let era = era(&"a".repeat(40));

    assert!(!builder.is_built(&era));
    fs::write(
        builder.library_path(&self::era(&"b".repeat(40))),
        b"library",
    )
    .unwrap();
    assert!(!builder.is_built(&era), "a library of another commit");
    fs::write(builder.library_path(&era), b"library").unwrap();
    assert!(builder.is_built(&era));
}

#[test]
fn a_built_library_is_returned_without_writing_to_its_directory() {
    let dir = tempfile::tempdir().unwrap();
    let builder = builder(dir.path(), None);
    let era = era(&"a".repeat(40));
    fs::write(builder.library_path(&era), b"library").unwrap();

    assert_eq!(builder.build(&era).unwrap(), builder.library_path(&era));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn the_libraries_of_an_era_s_other_commits_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let builder = builder(dir.path(), None);
    let era = PastEra {
        id: EraId(1),
        ..era(&"a".repeat(40))
    };
    let own = builder.library_path(&era);
    let other = builder.library_path(&PastEra { commit: "b", ..era });
    let other_partial = with_suffix(&other, ".partial");
    let other_era = builder.library_path(&PastEra {
        id: EraId(10),
        ..era
    });
    for file in [&own, &other, &other_partial, &other_era] {
        fs::write(file, b"library").unwrap();
    }

    builder.remove_other_libraries(&era).unwrap();

    assert!(own.is_file());
    assert!(other_era.is_file());
    assert!(!other.exists());
    assert!(!other_partial.exists());
}

#[test]
fn a_commit_is_exported_from_the_local_repository() {
    let dir = tempfile::tempdir().unwrap();
    let builder = builder(dir.path(), Some(repo_root()));
    let dest = dir.path().join("source");

    builder.export(&head(), &dest).unwrap();

    assert!(dest.join("lez/eras/lib/Cargo.toml").is_file());
    assert!(
        !dir.path().join("build/commits.git").exists(),
        "nothing fetched"
    );
}

#[test]
fn the_whole_tree_is_exported_from_a_subdirectory_of_the_repository() {
    let dir = tempfile::tempdir().unwrap();
    let builder = builder(dir.path(), Some(PathBuf::from(env!("CARGO_MANIFEST_DIR"))));
    let dest = dir.path().join("source");

    builder.export(&head(), &dest).unwrap();

    assert!(dest.join("Cargo.toml").is_file());
    assert!(dest.join("lez/eras/lib/Cargo.toml").is_file());
}

#[test]
fn a_commit_missing_locally_is_fetched_alone_from_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = builder(dir.path(), None);
    builder.source = repo_root().into_os_string();
    let dest = dir.path().join("source");

    builder.export(&head(), &dest).unwrap();

    assert!(dest.join("lez/eras/lib/Cargo.toml").is_file());
    assert!(has_commit(&dir.path().join("build/commits.git"), &head()));
    let dump = fs::read(dest.join("test_fixtures/fixtures/prebuilt_sequencer_db.dump")).unwrap();
    assert!(
        dump.starts_with(b"version https://git-lfs"),
        "LFS files stay pointers"
    );
}

#[test]
fn an_unknown_commit_fails_to_export() {
    let dir = tempfile::tempdir().unwrap();
    let mut builder = builder(dir.path(), Some(repo_root()));
    builder.source = repo_root().into_os_string();

    let err = builder
        .export(&"0".repeat(40), &dir.path().join("source"))
        .unwrap_err();

    assert!(format!("{err:#}").contains("Fetching commit"), "{err:#}");
}

/// A release build of `era_lib` from the last commit, which takes minutes.
#[test]
#[ignore = "builds era_lib in release from scratch"]
fn the_library_of_a_commit_is_built_once() {
    let dir = tempfile::tempdir().unwrap();
    let builder = builder(dir.path(), Some(repo_root()));
    let era = era(&head());

    let library = builder.build(&era).unwrap();

    assert!(library.is_file());
    assert!(builder.is_built(&era));
    assert!(
        !dir.path().join("build/era_0/source").exists(),
        "the source is removed"
    );
    let modified = fs::metadata(&library).unwrap().modified().unwrap();
    builder.build(&era).unwrap();
    assert_eq!(
        fs::metadata(&library).unwrap().modified().unwrap(),
        modified
    );
}

fn builder(eras_dir: &Path, local_repo: Option<PathBuf>) -> Builder {
    Builder {
        eras_dir: eras_dir.to_owned(),
        local_repo,
        source: OsString::new(),
        output: BuildOutput::Logged,
    }
}

fn era(commit: &str) -> PastEra {
    PastEra {
        id: EraId(0),
        commit: commit.to_owned().leak(),
        abi_version: era_core::abi::ABI_VERSION,
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn head() -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root())
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
