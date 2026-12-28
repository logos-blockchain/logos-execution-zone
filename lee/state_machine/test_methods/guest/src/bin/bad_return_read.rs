// A user ecall that makes the host read the last return into an empty buffer.
fn main() {
    #[cfg(target_os = "zkvm")]
    unsafe {
        core::arch::asm!(
            "ecall",
            in("t0") 2_u32,
            in("t6") 8_u32,
            inlateout("a0") 0_u32 => _,
            inlateout("a1") 0_u32 => _,
            in("a2") 0_u32,
        );
    }
    risc0_zkvm::guest::env::commit_slice(b"survived");
}
