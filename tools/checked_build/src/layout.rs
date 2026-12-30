//! Where a checked program's parts live, rules v1. The window and stack sizes may still change.

use std::ops::Range;

pub const CODE: Range<u32> = 0x2000_0000..0x2040_0000;
/// One byte per 4-byte code slot, 1 if a run starts there.
pub const RUN_STARTS: Range<u32> = 0x3000_0000..0x3010_0000;
/// The data window: stack, globals, read-only data and heap. A guard bounds an access's base, and
/// the access adds its own offset, so nothing else may live within 2 KB of either end.
pub const DATA: Range<u32> = 0x4000_0000..0x8000_0000;
/// The lowest value `sp` may have. One page below it is spare, for offsets below `sp`.
pub const STACK_BOTTOM: u32 = 0x4000_1000;
/// Where `sp` starts, and its highest value. The stack grows down from here.
pub const STACK_TOP: u32 = 0x4010_0000;
/// Where the build tool puts globals and read-only data. The heap follows them.
pub const GLOBALS: u32 = 0x4010_1000;
/// A risc0 memory page. Segments start on one.
pub const PAGE_SIZE: u32 = 0x400;
pub const MAX_SEGMENTS: usize = 8;
/// Memory all segments together may load.
pub const MAX_LOADED: u32 = 0x0080_0000;
