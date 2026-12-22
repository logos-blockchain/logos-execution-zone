use std::{any::type_name, mem};

use super::*;

/// The `repr(C)` layout of a struct: its size, alignment and field offsets.
macro_rules! layout {
    ($type:ident { $($field:ident),+ $(,)? }) => {{
        let mut lines = vec![format!(
            "{}: size {}, align {}",
            stringify!($type),
            mem::size_of::<$type<'_>>(),
            mem::align_of::<$type<'_>>(),
        )];
        $(lines.push(format!(
            "  {}: offset {}",
            stringify!($field),
            mem::offset_of!($type<'_>, $field),
        ));)+
        lines.join("\n")
    }};
}

/// Pins the part of the ABI every version keeps. Every era library relies on it: never accept a
/// change to this snapshot.
#[test]
fn the_stable_abi_never_changes() {
    type EraInfo<'unused> = super::EraInfo;
    type Buf<'unused> = super::Buf;

    let text = [
        format!(
            "{}: {}",
            String::from_utf8_lossy(ERA_INFO_SYMBOL),
            type_name::<EraInfoFn>()
        ),
        format!("FreeBufFn: {}", type_name::<FreeBufFn>()),
        layout!(EraInfo {
            abi_version,
            era_id
        }),
        layout!(Slice { ptr, len }),
        layout!(Buf {
            ptr,
            len,
            cap,
            free
        }),
    ]
    .join("\n");

    insta::with_settings!({
        snapshot_path => "../snapshots",
        prepend_module_to_snapshot => false,
        omit_expression => true,
    }, {
        insta::assert_snapshot!("abi_stable", text);
    });
}
