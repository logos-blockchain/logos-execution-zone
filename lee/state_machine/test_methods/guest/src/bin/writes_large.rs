use risc0_zkvm::guest::env;

// Writes `len` guest bytes `repeat` times to stdout (mode 1), a new pipe (mode 2) or the journal
// (mode 3), so the host must cap what a guest makes it read.

// 0x10000 is guest stack memory, read by the host and never dereferenced here.
unsafe extern "C" {
    fn sys_write(fd: u32, write_ptr: *const u8, nbytes: usize);
    fn sys_pipe(pipefd: *mut u32) -> i32;
}

fn main() {
    let (mode, len, repeat): (u32, u32, u32) = env::read();
    let mut fds = [0_u32; 2];
    let fd = match mode {
        1 => 1,
        2 => {
            // SAFETY: `fds` holds the two descriptors `sys_pipe` writes.
            unsafe {
                sys_pipe(fds.as_mut_ptr());
            }
            fds[1]
        }
        3 => {
            let bytes = vec![0_u8; usize::try_from(len).expect("u32 fits in usize")];
            for _ in 0..repeat {
                env::commit_slice(&bytes);
            }
            return;
        }
        _ => {
            env::commit_slice(b"none");
            return;
        }
    };
    let len = usize::try_from(len).expect("u32 fits in usize");
    for _ in 0..repeat {
        // SAFETY: the host only reads guest memory at this address.
        unsafe {
            sys_write(fd, core::ptr::without_provenance(0x0001_0000), len);
        }
    }
    env::commit_slice(b"done");
}
