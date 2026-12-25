//! Opening the libraries of past eras.

use std::{
    collections::BTreeMap,
    ops::Bound,
    path::{Path, PathBuf},
    sync::Arc,
};

use era_core::{
    EraId, PastEra,
    abi::{stable, v1},
};
use libloading::Library;

use crate::{EraLibrary, abi_v1::AbiV1};

/// Why the library of a past era did not load.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error(
        "era {era} library not found in {}: rebuild the sequencer from source (`cargo build`), or \
         run `era_builder {era}` and pass `--eras-dir`",
        dir.display()
    )]
    Missing { era: EraId, dir: PathBuf },
    #[error("era {era} library {} does not load", path.display())]
    Open {
        era: EraId,
        path: PathBuf,
        source: libloading::Error,
    },
    #[error(
        "{} is the library of era {found_era} with ABI version {found_abi}, not of era {era} with \
         ABI version {abi}",
        path.display()
    )]
    Mismatch {
        path: PathBuf,
        era: EraId,
        abi: u32,
        found_era: EraId,
        found_abi: u32,
    },
    #[error("era {era} library speaks ABI version {abi}, which this node does not know")]
    UnknownAbi { era: EraId, abi: u32 },
}

/// The libraries of the past eras a node can replay.
#[derive(Clone, Default)]
pub struct PastEras {
    libraries: Arc<BTreeMap<EraId, Box<dyn EraLibrary>>>,
}

impl PastEras {
    /// Opens the library of every era in `eras` from `dir`. Libraries stay open until the process
    /// ends, since threads may hold on to their code.
    pub fn load(dir: &Path, eras: &[PastEra]) -> Result<Self, LoadError> {
        let libraries = eras
            .iter()
            .map(|era| Ok((era.id, open(dir, era)?)))
            .collect::<Result<_, LoadError>>()?;
        Ok(Self {
            libraries: Arc::new(libraries),
        })
    }

    #[must_use]
    pub fn get(&self, era: EraId) -> Option<&dyn EraLibrary> {
        self.libraries.get(&era).map(AsRef::as_ref)
    }

    /// The library of the past era that follows `era`, `None` when the node's own era does.
    #[must_use]
    pub fn after(&self, era: EraId) -> Option<&dyn EraLibrary> {
        self.libraries
            .range((Bound::Excluded(era), Bound::Unbounded))
            .next()
            .map(|(_, library)| library.as_ref())
    }
}

fn open(dir: &Path, era: &PastEra) -> Result<Box<dyn EraLibrary>, LoadError> {
    // An absolute path, so the system's library directories are never searched.
    let Ok(path) = dir.join(era.library_file_name()).canonicalize() else {
        return Err(LoadError::Missing {
            era: era.id,
            dir: dir.to_owned(),
        });
    };
    let failed = |source| LoadError::Open {
        era: era.id,
        path: path.clone(),
        source,
    };

    // SAFETY: an era library runs nothing when it is opened.
    let library: &'static Library =
        Box::leak(Box::new(unsafe { Library::new(&path) }.map_err(failed)?));
    // SAFETY: `era_info` has this type in every ABI version.
    let era_info: stable::EraInfoFn =
        *unsafe { library.get(stable::ERA_INFO_SYMBOL) }.map_err(failed)?;
    // SAFETY: the call takes nothing and only returns values.
    let info = unsafe { era_info() };
    if (info.era_id, info.abi_version) != (era.id.0, era.abi_version) {
        return Err(LoadError::Mismatch {
            path,
            era: era.id,
            abi: era.abi_version,
            found_era: EraId(info.era_id),
            found_abi: info.abi_version,
        });
    }

    match info.abi_version {
        v1::VERSION => {
            // SAFETY: the library reports this era and ABI version.
            let library = unsafe { AbiV1::bind(era.id, library) }.map_err(failed)?;
            Ok(Box::new(library))
        }
        abi => Err(LoadError::UnknownAbi { era: era.id, abi }),
    }
}
