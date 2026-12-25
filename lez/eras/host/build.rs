use std::{env, path::PathBuf};

use era_builder::{BuildOutput, Builder, ERAS_DIR_VAR, SOURCE_VAR};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed={ERAS_DIR_VAR}");
    println!("cargo:rerun-if-env-changed={SOURCE_VAR}");

    let eras_dir = env::var_os(ERAS_DIR_VAR).map_or_else(
        || {
            let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
            era_builder::eras_dir_for(&out_dir).unwrap_or_else(|| {
                panic!(
                    "No target directory holds {}: set {ERAS_DIR_VAR}",
                    out_dir.display()
                )
            })
        },
        PathBuf::from,
    );
    assert!(
        eras_dir.is_absolute(),
        "{ERAS_DIR_VAR} must be an absolute path, not {}",
        eras_dir.display()
    );
    println!("cargo:rustc-env=BUILT_ERAS_DIR={}", eras_dir.display());

    let builder = Builder {
        eras_dir,
        local_repo: env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from),
        source: era_builder::default_source(),
        output: BuildOutput::Logged,
    };
    for era in era_core::PAST_ERAS {
        // Cargo runs this again when a library is removed or replaced.
        println!(
            "cargo:rerun-if-changed={}",
            builder.library_path(era).display()
        );
        if !builder.is_built(era) {
            println!(
                "cargo:warning=Building the library of era {} from {}",
                era.id, era.commit
            );
        }
        if let Err(err) = builder.build(era) {
            panic!("Building the library of era {}: {err:#}", era.id);
        }
    }
}
