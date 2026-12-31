use sequencer_storage_actor::{Migration, encoding::SingletonKey, protocol::Store};

pub use self::v3::FinalConfigs;

pub mod v1;
pub mod v2;
pub mod v3;

/// Drops an index of version 1.
///
/// It can lack the config of a block the node had no body of, and nothing in it tells. The next
/// verdict reads the configs again.
pub struct DropV1;

impl Migration for DropV1 {
    type From = v1::FinalConfigs;
    type To = Option<Store<FinalConfigs>>;

    fn migrate(_key: SingletonKey, _value: v1::FinalConfigs) -> Self::To {
        None
    }
}

/// Drops an index of version 2.
///
/// It was not linked to the LIB, so a block of another chain that the node served may have hidden a
/// config from it, and nothing in it tells.
pub struct DropV2;

impl Migration for DropV2 {
    type From = v2::FinalConfigs;
    type To = Option<Store<FinalConfigs>>;

    fn migrate(_key: SingletonKey, _value: v2::FinalConfigs) -> Self::To {
        None
    }
}
