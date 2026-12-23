use risc0_zkvm::guest::env;

unsafe extern "C" {
    fn sys_rand(recv_buf: *mut u32, words: usize);
}

fn main() {
    let mut words = [0_u32; 8];
    // SAFETY: `words` holds the eight words `sys_rand` writes.
    unsafe {
        sys_rand(words.as_mut_ptr(), words.len());
    }
    env::commit_slice(&words);
}
