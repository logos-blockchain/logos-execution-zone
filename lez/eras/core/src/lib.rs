//! LEZ eras: the era ids, the table of past eras this node can replay, and the ABI of the
//! libraries that replay them.
//!
//! Every era's block encoding starts with its [`EraId`] as 4 little-endian bytes, so any node can
//! tell which era a block belongs to before it knows that era's block format.

use std::fmt;

pub mod abi;

/// The era this code runs natively.
pub const CURRENT_ERA: EraId = EraId(0);

/// Every past era, oldest first and without gaps: each one migrates from the era before it.
///
/// After a change, run `cargo run -p era_builder -- --list > lez/eras/past_eras.json`.
pub const PAST_ERAS: &[PastEra] = &[];

/// A LEZ era. Not Bedrock's era, which is a separate schedule of L1 parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EraId(pub u32);

impl EraId {
    /// Length of the era id at the start of an encoded block.
    pub const ENCODED_LEN: usize = 4;

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; Self::ENCODED_LEN] {
        self.0.to_le_bytes()
    }

    #[must_use]
    pub const fn from_le_bytes(bytes: [u8; Self::ENCODED_LEN]) -> Self {
        Self(u32::from_le_bytes(bytes))
    }

    /// The era an encoded block starts with, `None` when it is too short to hold one.
    #[must_use]
    pub fn of_encoded_block(bytes: &[u8]) -> Option<Self> {
        let prefix = bytes.first_chunk::<{ Self::ENCODED_LEN }>()?;
        Some(Self::from_le_bytes(*prefix))
    }

    /// The start of the file names of this era's libraries, one per commit, on this platform.
    #[must_use]
    pub fn library_file_prefix(self) -> String {
        format!("{}era_{}-", std::env::consts::DLL_PREFIX, self.0)
    }
}

impl fmt::Display for EraId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An era before [`CURRENT_ERA`], replayed through a library built from its last commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PastEra {
    pub id: EraId,
    /// The full hash of the era's last commit, which its library is built from.
    pub commit: &'static str,
    /// The ABI the library built from `commit` exposes.
    pub abi_version: u32,
}

impl PastEra {
    /// The file name of this era's library on this platform, which names the commit it is built
    /// from.
    #[must_use]
    pub fn library_file_name(&self) -> String {
        format!(
            "{}{}{}",
            self.id.library_file_prefix(),
            self.commit,
            std::env::consts::DLL_SUFFIX
        )
    }
}

/// How an era relates to this code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraKind {
    Current,
    Past(&'static PastEra),
    /// After [`CURRENT_ERA`]: only a newer version of this code can read it.
    Newer,
    /// Before [`CURRENT_ERA`] but missing from [`PAST_ERAS`].
    Unknown,
}

#[must_use]
pub fn era_kind(era: EraId) -> EraKind {
    if era == CURRENT_ERA {
        return EraKind::Current;
    }
    if era > CURRENT_ERA {
        return EraKind::Newer;
    }
    PAST_ERAS
        .iter()
        .find(|past| past.id == era)
        .map_or(EraKind::Unknown, EraKind::Past)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_era_round_trips_through_its_bytes() {
        let era = EraId(0x0102_0304);
        assert_eq!(era.to_le_bytes(), [4, 3, 2, 1]);
        assert_eq!(EraId::from_le_bytes(era.to_le_bytes()), era);
    }

    #[test]
    fn an_encoded_block_starts_with_its_era() {
        assert_eq!(EraId::of_encoded_block(&[7, 0, 0, 0, 9, 9]), Some(EraId(7)));
        assert_eq!(EraId::of_encoded_block(&[7, 0, 0]), None);
    }

    #[test]
    fn an_era_library_is_named_after_its_era_and_commit() {
        let era = PastEra {
            id: EraId(3),
            commit: "abc",
            abi_version: 1,
        };
        let name = era.library_file_name();
        assert!(name.starts_with(&EraId(3).library_file_prefix()), "{name}");
        assert!(name.contains("era_3-abc"), "{name}");
        assert!(name.ends_with(std::env::consts::DLL_SUFFIX), "{name}");
        assert!(
            !name.starts_with(&EraId(33).library_file_prefix()),
            "{name}"
        );
    }

    #[test]
    fn eras_are_classified_against_the_current_one() {
        assert_eq!(era_kind(CURRENT_ERA), EraKind::Current);
        assert_eq!(era_kind(EraId(CURRENT_ERA.0 + 1)), EraKind::Newer);
    }

    #[test]
    fn a_buf_holds_its_bytes_until_dropped() {
        let buf = abi::stable::Buf::from_vec(vec![1, 2, 3]);
        assert_eq!(buf.as_slice(), &[1, 2, 3]);
        drop(buf);

        assert!(abi::stable::Buf::EMPTY.as_slice().is_empty());
        assert!(abi::stable::Buf::from_vec(Vec::new()).as_slice().is_empty());
    }

    #[test]
    fn a_slice_lends_the_bytes_it_was_made_from() {
        let bytes = vec![1, 2, 3];
        assert_eq!(
            abi::stable::Slice::from(bytes.as_slice()).as_slice(),
            &[1, 2, 3]
        );
        assert!(abi::stable::Slice::from(&[][..]).as_slice().is_empty());
    }

    #[test]
    fn past_eras_are_all_eras_before_the_current_one_in_order() {
        let past: Vec<_> = PAST_ERAS.iter().map(|past| past.id).collect();
        let expected: Vec<_> = (0..CURRENT_ERA.0).map(EraId).collect();
        assert_eq!(past, expected);
    }
}
