// A user ecall named `SYS_READ` with no byte count, which trips an assert in risc0's host.
fn main() {
    #[cfg(target_os = "zkvm")]
    {
        let name = c"risc0_zkvm_platform::syscall::nr::SYS_READ";
        let mut buf = [0_u32; 1];
        unsafe {
            core::arch::asm!(
                "ecall",
                in("t0") 2_u32,
                in("t6") 13_u32,
                inlateout("a0") buf.as_mut_ptr() => _,
                inlateout("a1") 1_u32 => _,
                in("a2") name.as_ptr(),
                in("a3") 0_u32,
                in("a4") 0_u32,
            );
        }
    }
    risc0_zkvm::guest::env::commit_slice(b"survived");
}
