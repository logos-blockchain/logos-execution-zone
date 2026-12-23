// Copyright 2025 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![cfg_attr(target_os = "zkvm", no_std)]
#![cfg_attr(target_os = "zkvm", no_main)]

#[cfg(not(target_os = "zkvm"))]
const fn main() {}

#[cfg(target_os = "zkvm")]
#[allow(static_mut_refs)]
mod zkvm {
    use core::{
        arch::{asm, global_asm},
        cmp::min,
        mem::MaybeUninit,
    };

    use include_bytes_aligned::include_bytes_aligned;
    use lez_kernel::{
        output_digest, random_block, sha256, Trailer, BAD_KERNEL_CALL, C_CALL, C_INPUT, C_RANDOM,
        C_READ, C_SHA_BLOCK, C_START, C_WRITE, DATA, EXIT, MAX_INPUT, MAX_JOURNAL, OK, OUT_OF_GAS,
        PANIC, STACK_TOP, TRAILER_SIZE, TRAILER_VERSION, TRAP,
    };
    use risc0_zkvm_platform::syscall::{nr, Syscall};

    const MACHINE_MODE: u32 = 1;
    const HALT_TERMINATE: u32 = 0;
    const HOST_ECALL_TERMINATE: u32 = 0;
    const HOST_ECALL_READ: u32 = 1;
    const HOST_ECALL_WRITE: u32 = 2;
    const HOST_ECALL_SHA: u32 = 4;
    const HOST_ECALL_BIGINT: u32 = 5;
    const WORD_SIZE: u32 = 4;
    const DIGEST_WORDS: usize = 8;
    const BLOCK_WORDS: usize = 2 * DIGEST_WORDS;
    const MAX_IO_BYTES: u32 = 1024;
    const MAX_SHA_COUNT: u32 = 10;
    const USER_REGS_ADDR: u32 = 0xffff_0080;
    const GLOBAL_OUTPUT_ADDR: u32 = 0xffff_0240;
    /// Where the kernel keeps the journal: well above its own image, well below its stack.
    const JOURNAL_ADDR: u32 = 0xd000_0000;
    /// Where the kernel keeps what the host supplies at the start: the gas limit (8 bytes), then
    /// the input frame, which is the input's length (4 bytes) and the input.
    const START_ADDR: u32 = 0xe000_0000;
    const FRAME_ADDR: u32 = START_ADDR + 8;
    const FD_STDIN: u32 = 0;
    const FD_STDOUT: u32 = 1;
    const FD_STDERR: u32 = 2;
    const FD_JOURNAL: u32 = 3;
    const REG_SP: usize = 2;
    const REG_GP: usize = 3;
    const REG_TP: usize = 4;
    const REG_A0: usize = 10;
    const REG_A1: usize = 11;
    const REG_A3: usize = 13;
    const REG_A4: usize = 14;
    const REG_A5: usize = 15;
    const REG_S10: usize = 26;

    const SHA_K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    global_asm!(include_str!("kernel.s"));

    const MODMUL_256: &[u8] = include_bytes_aligned!(4, "bigint_v1compat/modmul_256.blob");
    const MUL_256: &[u8] = include_bytes_aligned!(4, "bigint_v1compat/mul_256.blob");
    const BIGINT_OP_MULTIPLY: u32 = 0;
    const BIGINT_WIDTH_WORDS: usize = 256 / 8 / WORD_SIZE as usize;

    #[repr(C)]
    pub struct BigIntBlobHeader {
        pub nondet_program_size: u32,
        pub verify_program_size: u32,
        pub consts_size: u32,
        pub temp_size: u32,
    }

    /// Whether the program's buffer lies inside the data window.
    fn in_window(ptr: u32, len: u32) -> bool {
        len == 0 || (ptr >= DATA.start && u64::from(ptr) + u64::from(len) <= u64::from(DATA.end))
    }

    /// Ends the run unless the program's buffer lies inside the data window.
    fn check_bytes(ptr: u32, len: u32) {
        if !in_window(ptr, len) {
            end(BAD_KERNEL_CALL, 0);
        }
    }

    /// [`check_bytes`], for a buffer of words: it must also start at a word boundary.
    fn check_words<T>(ptr: *const T, words: usize) {
        if ptr as u32 & 3 != 0 {
            end(BAD_KERNEL_CALL, 0);
        }
        check_bytes(ptr as u32, words as u32 * WORD_SIZE);
    }

    /// Takes `amount` from the gas the program has left in `tp`, or ends the run.
    fn charge(amount: u64) {
        let left = get_ureg(REG_TP) as i32;
        match u64::try_from(left)
            .ok()
            .and_then(|left| left.checked_sub(amount))
        {
            Some(left) => set_ureg(REG_TP, left as u32),
            None => end(OUT_OF_GAS, 0),
        }
    }

    /// The base charge, before the call is looked at.
    #[no_mangle]
    extern "C" fn charge_call() {
        charge(C_CALL);
    }

    #[no_mangle]
    unsafe extern "C" fn ecall_bigint_v1compat(
        result: *mut [u32; BIGINT_WIDTH_WORDS],
        op: u32,
        x: *const [u32; BIGINT_WIDTH_WORDS],
        y: *const [u32; BIGINT_WIDTH_WORDS],
        modulus: *const [u32; BIGINT_WIDTH_WORDS],
    ) {
        check_words(result, BIGINT_WIDTH_WORDS);
        check_words(x, BIGINT_WIDTH_WORDS);
        check_words(y, BIGINT_WIDTH_WORDS);
        check_words(modulus, BIGINT_WIDTH_WORDS);

        if op != BIGINT_OP_MULTIPLY {
            end(BAD_KERNEL_CALL, 0);
        }

        unsafe {
            let mod_zero = (*modulus).iter().all(|e| *e == 0);
            let blob_ptr = if mod_zero {
                MUL_256.as_ptr()
            } else {
                MODMUL_256.as_ptr()
            };
            let header = blob_ptr as *const BigIntBlobHeader;
            let nondet_program_ptr = (header.add(1)) as *const u32;
            let verify_program_ptr = nondet_program_ptr.add((*header).nondet_program_size as usize);
            let consts_ptr = verify_program_ptr.add((*header).verify_program_size as usize);
            let temp_space = ((*header).temp_size as usize) << 2;

            if mod_zero {
                let mut temp_result = MaybeUninit::<[[u32; BIGINT_WIDTH_WORDS]; 2]>::uninit();

                asm!("sub sp, sp, {temp_space}", temp_space = in(reg) temp_space);
                host_ecall_bigint_3(
                    nondet_program_ptr,
                    verify_program_ptr,
                    consts_ptr,
                    blob_ptr,
                    x as *const u32,
                    y as *const u32,
                    temp_result.as_mut_ptr() as *const u32,
                );
                asm!("add sp, sp, {temp_space}", temp_space = in(reg) temp_space);

                let temp_result = temp_result.assume_init();

                // Check for overflow of the result
                if temp_result[1].iter().any(|e| *e != 0) {
                    end(BAD_KERNEL_CALL, 0);
                }

                (*result).copy_from_slice(&temp_result[0]);
            } else {
                asm!("sub sp, sp, {temp_space}", temp_space = in(reg) temp_space);
                host_ecall_bigint_4(
                    nondet_program_ptr,
                    verify_program_ptr,
                    consts_ptr,
                    blob_ptr,
                    x as *const u32,
                    y as *const u32,
                    modulus as *const u32,
                    result as *const u32,
                );
                asm!("add sp, sp, {temp_space}", temp_space = in(reg) temp_space);
            }
        }
    }

    #[inline(always)]
    fn illegal_instruction() -> ! {
        unsafe { asm!("unimp", options(noreturn)) }
    }

    #[inline(always)]
    fn host_ecall_bigint_3(
        nondet_program_ptr: *const u32,
        verify_program_ptr: *const u32,
        consts_ptr: *const u32,
        blob_ptr: *const u8,
        a1: *const u32,
        a2: *const u32,
        a3: *const u32,
    ) {
        unsafe {
            asm!("ecall",
                in("a7") HOST_ECALL_BIGINT,
                in("t0") MACHINE_MODE,
                in("t1") nondet_program_ptr,
                in("t2") verify_program_ptr,
                in("t3") consts_ptr,
                in("a0") blob_ptr,
                in("a1") a1,
                in("a2") a2,
                in("a3") a3,
            )
        };
    }

    #[inline(always)]
    fn host_ecall_bigint_4(
        nondet_program_ptr: *const u32,
        verify_program_ptr: *const u32,
        consts_ptr: *const u32,
        blob_ptr: *const u8,
        a1: *const u32,
        a2: *const u32,
        a3: *const u32,
        a4: *const u32,
    ) {
        unsafe {
            asm!("ecall",
                in("a7") HOST_ECALL_BIGINT,
                in("t0") MACHINE_MODE,
                in("t1") nondet_program_ptr,
                in("t2") verify_program_ptr,
                in("t3") consts_ptr,
                in("a0") blob_ptr,
                in("a1") a1,
                in("a2") a2,
                in("a3") a3,
                in("a4") a4,
            )
        };
    }

    fn set_ureg(idx: usize, word: u32) {
        let base = USER_REGS_ADDR as *mut u32;
        unsafe { base.add(idx).write_volatile(word) };
    }

    #[allow(dead_code)]
    fn get_ureg(idx: usize) -> u32 {
        let base = USER_REGS_ADDR as *mut u32;
        unsafe { base.add(idx).read_volatile() }
    }

    #[allow(dead_code)]
    fn print(msg: &str) {
        let msg = msg.as_bytes();
        host_ecall_write(0, msg.as_ptr(), msg.len());
    }

    #[panic_handler]
    fn panic(info: &core::panic::PanicInfo) -> ! {
        use no_std_strings::{str256, str_format};
        let msg = str_format!(str256, "{}", info);
        host_ecall_write(1, msg.as_ptr(), msg.len());
        illegal_instruction()
    }

    /// SHA-256 compression of `count` blocks. The blocks are contiguous, or, for one block, two
    /// separate halves. The output state may be the input state.
    #[no_mangle]
    unsafe extern "C" fn ecall_sha(
        out_state: *mut [u32; DIGEST_WORDS],
        in_state: *const [u32; DIGEST_WORDS],
        block1_ptr: *const u32,
        block2_ptr: *const u32,
        count: u32,
    ) {
        charge(C_SHA_BLOCK * u64::from(count));
        check_words(out_state, DIGEST_WORDS);
        check_words(in_state, DIGEST_WORDS);
        // Copied first, so the calls below update the output state in place.
        let state = unsafe {
            *out_state = *in_state;
            &mut *out_state
        };
        if count == 0 {
            return;
        }

        let mut halves = [0u32; BLOCK_WORDS];
        let blocks = if block2_ptr == block1_ptr.wrapping_add(DIGEST_WORDS) {
            // Too many blocks to fit the window fail the check as a length of 4 GB would.
            check_words(block1_ptr, (count as usize).saturating_mul(BLOCK_WORDS));
            block1_ptr
        } else if count == 1 {
            check_words(block1_ptr, DIGEST_WORDS);
            check_words(block2_ptr, DIGEST_WORDS);
            unsafe {
                halves[..DIGEST_WORDS].copy_from_slice(&*block1_ptr.cast::<[u32; DIGEST_WORDS]>());
                halves[DIGEST_WORDS..].copy_from_slice(&*block2_ptr.cast::<[u32; DIGEST_WORDS]>());
            }
            halves.as_ptr()
        } else {
            end(BAD_KERNEL_CALL, 0)
        };
        let blocks =
            unsafe { core::slice::from_raw_parts(blocks.cast::<u8>(), count as usize * 64) };
        accelerated(state, blocks);
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn ecall_software(nr: usize, _name: u32, buf: *mut u8, len: u32) {
        match Syscall::from(nr) {
            // No arguments, and no cycle count: the host's is not proven.
            Syscall::Argc | Syscall::Argv => set_ureg(REG_A0, 0),
            Syscall::CycleCount => {
                set_ureg(REG_A0, 0);
                set_ureg(REG_A1, 0);
            }
            Syscall::Exit => end(OK, 0),
            // No variable is set.
            Syscall::Getenv => set_ureg(REG_A0, u32::MAX),
            // Logs are dropped.
            Syscall::Log => {}
            Syscall::Panic => sys_panic(),
            Syscall::Random => sys_random(buf, len),
            Syscall::Read => sys_read(buf, len),
            Syscall::Write => sys_write(),
            Syscall::Fork
            | Syscall::Keccak
            | Syscall::Pipe
            | Syscall::User
            | Syscall::VerifyIntegrity
            | Syscall::VerifyIntegrity2
            | Syscall::ProveZkr
            | Syscall::Unknown(_) => end(BAD_KERNEL_CALL, 0),
        }
    }

    fn host_ecall_write(fd: u32, msg_ptr: *const u8, msg_len: usize) -> u32 {
        let rlen: u32;
        unsafe {
            asm!("ecall",
                in("a7") HOST_ECALL_WRITE,
                inout("a0") fd => rlen,
                in("a1") msg_ptr,
                in("a2") msg_len,
            )
        };
        rlen
    }

    fn host_ecall_read(fd: u32, ptr: *mut u8, nbytes: u32) -> u32 {
        let rlen: u32;
        unsafe {
            asm!("ecall",
                in("a7") HOST_ECALL_READ,
                inout("a0") fd => rlen,
                in("a1") ptr,
                in("a2") nbytes,
            )
        };
        rlen
    }

    fn host_syscall(fd: u32) -> u32 {
        host_ecall_read(fd, core::ptr::null_mut(), 0)
    }

    fn read_a0_a1() -> (u32, u32) {
        let mut buf = [0u32, 0u32];
        host_ecall_read(
            0,
            buf.as_mut_ptr() as *mut u8,
            core::mem::size_of_val(&buf) as u32,
        );
        (buf[0], buf[1])
    }

    /// The gas the run started with.
    static mut GAS_LIMIT: u64 = 0;
    /// SHA-256 of the input frame.
    static mut INPUT_HASH: [u8; 32] = [0; 32];
    /// Size of the input frame, and how much of it the program has read.
    static mut FRAME_LEN: usize = 0;
    static mut FRAME_POS: usize = 0;
    /// How many bytes of the random stream the program has taken.
    static mut RANDOM_POS: u64 = 0;

    fn kernel_bytes(addr: u32, len: usize) -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) }
    }

    /// Fills `dst`, which starts at a word boundary, from the host's stdin, at most 1 KB per
    /// read. If the host returns fewer bytes, the session stops without a receipt.
    fn read_stdin(dst: &mut [u8]) {
        for chunk in dst.chunks_mut(MAX_IO_BYTES as usize) {
            let len = chunk.len() as u32;
            // The host reads fd and length from the program's registers.
            set_ureg(REG_A3, FD_STDIN);
            set_ureg(REG_A4, len);
            // Whole words arrive in the buffer, and the last 1 to 3 bytes in a word of the reply.
            let whole = len & !3;
            host_ecall_read(nr::SYS_READ.as_ptr() as u32, chunk.as_mut_ptr(), whole);
            let (read, last) = read_a0_a1();
            if read != len {
                illegal_instruction()
            }
            let rest = &mut chunk[whole as usize..];
            rest.copy_from_slice(&last.to_le_bytes()[..rest.len()]);
        }
    }

    /// Runs before the program: takes the gas limit and the input from the host, the only values
    /// besides bigint results that come from it, and hashes the input. LEZ never starts a session
    /// with values out of range, so if they are, the session stops without a receipt.
    #[no_mangle]
    extern "C" fn kernel_start() {
        let head = kernel_bytes(START_ADDR, 12);
        read_stdin(head);
        let gas_limit = u64::from_le_bytes(head[..8].try_into().unwrap());
        let len = u32::from_le_bytes(head[8..].try_into().unwrap()) as usize;
        if gas_limit >= 1 << 31 || len > MAX_INPUT {
            illegal_instruction()
        }
        // LEZ has checked that the gas limit covers the start.
        let Some(gas) = gas_limit.checked_sub(C_START + C_INPUT * len as u64) else {
            illegal_instruction()
        };
        let frame = kernel_bytes(FRAME_ADDR, 4 + len);
        read_stdin(&mut frame[4..]);
        unsafe {
            GAS_LIMIT = gas_limit;
            FRAME_LEN = frame.len();
            INPUT_HASH = sha256(frame, accelerated);
        }
        // What the program's guards and counters rely on. Every other register starts at zero.
        for reg in 0..32 {
            set_ureg(reg, 0);
        }
        set_ureg(REG_SP, STACK_TOP);
        set_ureg(REG_GP, DATA.start);
        set_ureg(REG_S10, DATA.end - DATA.start - WORD_SIZE);
        set_ureg(REG_TP, gas as u32);
    }

    fn sys_random(buf: *mut u8, nwords: u32) {
        let nbytes = nwords.saturating_mul(WORD_SIZE);
        charge(C_RANDOM * u64::from(nbytes));
        check_bytes(buf as u32, nbytes);
        let mut rest = unsafe { core::slice::from_raw_parts_mut(buf, nbytes as usize) };
        let mut pos = unsafe { RANDOM_POS };
        while !rest.is_empty() {
            let block = random_block(unsafe { &INPUT_HASH }, pos >> 5, accelerated);
            let from = (pos & 31) as usize;
            let (head, tail) = rest.split_at_mut(min(rest.len(), 32 - from));
            head.copy_from_slice(&block[from..from + head.len()]);
            pos += head.len() as u64;
            rest = tail;
        }
        unsafe { RANDOM_POS = pos };
    }

    /// Copies the next bytes of the input frame, and returns how many in `a0`: fewer than asked
    /// at the end of the frame. Never asks the host.
    fn sys_read(buf: *mut u8, nbytes: u32) {
        // a3: fd

        if get_ureg(REG_A3) != FD_STDIN {
            end(BAD_KERNEL_CALL, 0);
        }
        check_bytes(buf as u32, nbytes);
        let (pos, len) = unsafe { (FRAME_POS, FRAME_LEN) };
        let count = min(nbytes as usize, len - pos);
        charge(C_READ * count as u64);
        if count > 0 {
            let frame = kernel_bytes(FRAME_ADDR, len);
            let out = unsafe { core::slice::from_raw_parts_mut(buf, count) };
            out.copy_from_slice(&frame[pos..pos + count]);
            unsafe { FRAME_POS = pos + count };
        }
        set_ureg(REG_A0, count as u32);
    }

    /// Bytes of the journal the program has written.
    static mut JOURNAL_LEN: usize = 0;

    fn journal() -> &'static mut [u8] {
        kernel_bytes(JOURNAL_ADDR, MAX_JOURNAL + TRAILER_SIZE)
    }

    /// A write on the host's `fd`, under the kernel's own name for the call. The host reads fd,
    /// address and length from the program's registers.
    fn host_write(fd: u32, ptr: u32, len: u32) {
        set_ureg(REG_A3, fd);
        set_ureg(REG_A4, ptr);
        set_ureg(REG_A5, len);
        host_syscall(nr::SYS_WRITE.as_ptr() as u32);
    }

    /// risc0's SHA accelerator, at most `MAX_SHA_COUNT` blocks per call.
    fn accelerated(state: &mut [u32; 8], blocks: &[u8]) {
        for chunk in blocks.chunks(MAX_SHA_COUNT as usize * 64) {
            unsafe {
                asm!("ecall",
                    in("a7") HOST_ECALL_SHA,
                    in("a0") state.as_ptr(),
                    in("a1") state.as_mut_ptr(),
                    in("a2") chunk.as_ptr(),
                    in("a3") chunk.len() / 64,
                    in("a4") SHA_K.as_ptr(),
                )
            };
        }
    }

    /// Ends the run: hands the journal to the host and halts with its digest. Only `OK` keeps
    /// the program's output. Every run halts with exit code 0, whatever its status.
    fn end(status: u8, exit_code: u32) -> ! {
        let output = if status == OK {
            unsafe { JOURNAL_LEN }
        } else {
            0
        };
        let len = output + TRAILER_SIZE;
        let journal = &mut journal()[..len];
        // What is left is in `tp`: less than nothing when a counter ran out.
        let gas_limit = unsafe { GAS_LIMIT };
        let left = get_ureg(REG_TP) as i32;
        let gas_used = match u64::try_from(left) {
            Ok(left) if status != OUT_OF_GAS => gas_limit.saturating_sub(left),
            _ => gas_limit,
        };
        let trailer = Trailer {
            version: TRAILER_VERSION,
            status,
            exit_code,
            gas_limit,
            gas_used,
            input_hash: unsafe { INPUT_HASH },
        };
        journal[output..].copy_from_slice(&trailer.encode());
        // The only write to the host's journal.
        host_write(FD_JOURNAL, JOURNAL_ADDR, len as u32);

        let digest = output_digest(&sha256(journal, accelerated), |bytes| {
            sha256(bytes, accelerated)
        });
        let out = GLOBAL_OUTPUT_ADDR as *mut u32;
        for (index, word) in digest.chunks_exact(WORD_SIZE as usize).enumerate() {
            let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            unsafe { out.add(index).write_volatile(word) };
        }
        unsafe {
            asm!("ecall", "unimp",
                in("a7") HOST_ECALL_TERMINATE,
                in("a0") HALT_TERMINATE,
                in("a1") 0,
                options(noreturn),
            )
        }
    }

    /// The halt type is in the low byte of `a0` and the program's exit code in the next. The
    /// digest the program passes is ignored.
    #[no_mangle]
    extern "C" fn ecall_halt(a0: u32) -> ! {
        let exit_code = (a0 >> 8) & 0xff;
        if a0 & 0xff != HALT_TERMINATE {
            end(BAD_KERNEL_CALL, 0)
        } else if exit_code == 0 {
            end(OK, 0)
        } else {
            end(EXIT, exit_code)
        }
    }

    /// The call the exits of a checked program make, with the failure status in `a0`.
    #[no_mangle]
    extern "C" fn ecall_lez_end(status: u32) -> ! {
        match u8::try_from(status) {
            Ok(status @ OUT_OF_GAS..=TRAP) => end(status, 0),
            _ => end(BAD_KERNEL_CALL, 0),
        }
    }

    #[no_mangle]
    extern "C" fn ecall_bad() -> ! {
        end(BAD_KERNEL_CALL, 0)
    }

    fn sys_panic() -> ! {
        // a3: msg_ptr
        // a4: msg_len

        // The first 1 KB of the message goes to the host as a log.
        let (ptr, len) = (get_ureg(REG_A3), min(get_ureg(REG_A4), MAX_IO_BYTES));
        if len > 0 && in_window(ptr, len) {
            host_write(FD_STDERR, ptr, len);
        }
        end(PANIC, 0)
    }

    fn sys_write() {
        // a3: fd
        // a4: buf_ptr
        // a5: buf_nbytes

        let (fd, ptr, len) = (get_ureg(REG_A3), get_ureg(REG_A4), get_ureg(REG_A5));
        match fd {
            // Dropped, like logs: a panic's message is all the host's stderr gets.
            FD_STDOUT | FD_STDERR => return,
            FD_JOURNAL => {}
            _ => end(BAD_KERNEL_CALL, 0),
        }
        // The journal stays in the kernel until the run ends.
        let start = unsafe { JOURNAL_LEN };
        charge(C_WRITE * u64::from(len));
        check_bytes(ptr, len);
        if len as usize > MAX_JOURNAL - start {
            end(BAD_KERNEL_CALL, 0);
        }
        if len > 0 {
            let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
            journal()[start..start + bytes.len()].copy_from_slice(bytes);
            unsafe { JOURNAL_LEN = start + bytes.len() };
        }
    }
}
