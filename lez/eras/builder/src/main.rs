//! `era_builder [--out DIR] [ERA...]`: builds the libraries of the past eras named, or of every
//! past era, into `DIR`: by default `$LEZ_ERAS_DIR`, else `eras`.
//!
//! `era_builder --list`: prints the table of past eras as JSON.

use std::{
    env,
    path::{self, PathBuf},
};

use anyhow::{Context as _, Result, bail};
use era_builder::{BuildOutput, Builder, ERAS_DIR_VAR};
use era_core::{EraId, PAST_ERAS, PastEra};

const USAGE: &str = "Usage: era_builder [--out DIR] [ERA...]\n       era_builder --list";

#[expect(clippy::print_stdout, reason = "the binary reports what it built")]
fn main() -> Result<()> {
    let mut eras_dir =
        env::var_os(ERAS_DIR_VAR).map_or_else(|| PathBuf::from("eras"), PathBuf::from);
    let mut named = Vec::new();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--list" => {
                println!("{}", era_builder::eras_json(PAST_ERAS));
                return Ok(());
            }
            "--out" => eras_dir = args.next().context(USAGE)?.into(),
            _ => named.push(past_era(&arg)?),
        }
    }
    let eras: Vec<&PastEra> = if named.is_empty() {
        PAST_ERAS.iter().collect()
    } else {
        named
    };
    if eras.is_empty() {
        println!("There are no past eras to build");
    }

    let builder = Builder {
        eras_dir: path::absolute(eras_dir)?,
        local_repo: env::current_dir().ok(),
        source: era_builder::default_source(),
        output: BuildOutput::Shown,
    };
    for era in eras {
        if !builder.is_built(era) {
            println!("Building the library of era {} from {}", era.id, era.commit);
        }
        let library = builder.build(era)?;
        println!("Era {}: {}", era.id, library.display());
    }
    Ok(())
}

fn past_era(arg: &str) -> Result<&'static PastEra> {
    let id = EraId(
        arg.parse()
            .with_context(|| format!("Not an era: {arg}\n{USAGE}"))?,
    );
    let Some(era) = PAST_ERAS.iter().find(|era| era.id == id) else {
        bail!("Era {id} is not a past era");
    };
    Ok(era)
}
