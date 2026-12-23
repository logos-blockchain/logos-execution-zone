//! Public programs on risc0's rv32im executor, with host calls that depend only on the program and
//! its input: randomness is fixed, and keccak, pipes and `verify` are refused.

use std::cell::{Cell, RefCell};

use anyhow::{Context as _, Result, bail};
use risc0_binfmt::{ByteAddr, ExitCode, MemoryImage};
use risc0_circuit_rv32im::{
    MAX_INSN_CYCLES, TerminateState,
    execute::{
        CycleLimit, DEFAULT_SEGMENT_LIMIT_PO2, Executor, MAX_IO_BYTES, Syscall, SyscallContext,
    },
};
use risc0_zkvm::sha::Digest;
use risc0_zkvm_platform::{
    WORD_SIZE, fileno,
    syscall::{
        halt,
        nr::{
            SYS_ARGC, SYS_CYCLE_COUNT, SYS_GETENV, SYS_LOG, SYS_PANIC, SYS_RANDOM, SYS_READ,
            SYS_WRITE,
        },
        reg_abi::{REG_A3, REG_A4, REG_A5},
    },
};

const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRun {
    pub journal: Vec<u8>,
    pub cycles: u64,
    pub exit_code: ExitCode,
}

struct Host<'stdin> {
    stdin: &'stdin [u8],
    read: Cell<usize>,
    journal: RefCell<Vec<u8>>,
    output: Cell<usize>,
    output_cap: usize,
    journal_cap: usize,
    returned: Cell<(u32, u32)>,
}

impl Host<'_> {
    fn call(
        &self,
        name: &str,
        ctx: &mut impl SyscallContext,
        to_guest: &mut [u32],
    ) -> Result<(u32, u32)> {
        if name == SYS_READ.as_str() {
            return self.sys_read(ctx, to_guest);
        }
        if name == SYS_RANDOM.as_str() {
            // Fixed, so every node runs a program to the same result.
            to_guest.fill(0);
            return Ok((words_len(to_guest)?, 0));
        }
        if name == SYS_GETENV.as_str() {
            let max = usize::try_from(MAX_IO_BYTES)?;
            let len = usize::try_from(ctx.peek_register(REG_A4)?)?.min(max.saturating_add(1));
            let addr = ByteAddr(ctx.peek_register(REG_A3)?);
            std::str::from_utf8(&ctx.peek_region(addr, len)?)?;
            if len > max {
                bail!("sys_getenv failure: env var name is too large");
            }
            return Ok((u32::MAX, 0));
        }
        if !to_guest.is_empty() {
            bail!("invalid {name} call");
        }
        if name == SYS_ARGC.as_str() {
            Ok((0, 0))
        } else if name == SYS_WRITE.as_str() {
            let fd = ctx.peek_register(REG_A3)?;
            let bytes = guest_bytes(ctx, REG_A4, REG_A5, self.room(fd)?)?;
            self.write(fd, &bytes)?;
            Ok((0, 0))
        } else if name == SYS_LOG.as_str() {
            // Counted with the prefix and newline risc0 writes around it.
            let prefix = format!("R0VM[{}] ", ctx.get_cycle());
            let room = self
                .room(fileno::STDOUT)?
                .saturating_sub(prefix.len().saturating_add(1));
            let bytes = guest_bytes(ctx, REG_A3, REG_A4, room)?;
            self.write(fileno::STDOUT, prefix.as_bytes())?;
            self.write(fileno::STDOUT, &bytes)?;
            self.write(fileno::STDOUT, b"\n")?;
            Ok((0, 0))
        } else if name == SYS_CYCLE_COUNT.as_str() {
            let cycle = ctx.get_cycle();
            Ok((
                u32::try_from(cycle >> 32_u32)?,
                u32::try_from(cycle & u64::from(u32::MAX))?,
            ))
        } else if name == SYS_PANIC.as_str() {
            let bytes = guest_bytes(ctx, REG_A3, REG_A4, self.output_cap)?;
            bail!("Guest panicked: {}", String::from_utf8_lossy(&bytes));
        } else {
            bail!("Unsupported host call: {name}")
        }
    }

    fn sys_read(&self, ctx: &mut impl SyscallContext, to_guest: &mut [u32]) -> Result<(u32, u32)> {
        let fd = ctx.peek_register(REG_A3)?;
        let nbytes = usize::try_from(ctx.peek_register(REG_A4)?)?;
        if fd != fileno::STDIN {
            bail!("sys_read of descriptor {fd}");
        }
        let main_buf: &mut [u8] = bytemuck::cast_slice_mut(to_guest);
        if nbytes < main_buf.len() {
            bail!("invalid sys_read call");
        }
        let main = self.take(main_buf);
        let mut end = [0_u8; WORD_SIZE];
        let left = nbytes.saturating_sub(main);
        let end_len = if left <= WORD_SIZE { left } else { 0 };
        let tail = self.take(end.get_mut(..end_len).context("short word")?);
        Ok((
            u32::try_from(main.saturating_add(tail))?,
            u32::from_le_bytes(end),
        ))
    }

    fn take(&self, buf: &mut [u8]) -> usize {
        let rest = self.stdin.get(self.read.get()..).unwrap_or_default();
        let n = buf.len().min(rest.len());
        buf.iter_mut().zip(rest).for_each(|(to, from)| *to = *from);
        self.read.set(self.read.get().saturating_add(n));
        n
    }

    fn room(&self, fd: u32) -> Result<usize> {
        Ok(match fd {
            fileno::JOURNAL => self.journal_cap.saturating_sub(self.journal.borrow().len()),
            fd if (1..super::GUEST_FDS).contains(&fd) => {
                self.output_cap.saturating_sub(self.output.get())
            }
            _ => bail!("Bad write file descriptor {fd}"),
        })
    }

    fn write(&self, fd: u32, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.room(fd)? {
            bail!("guest write to descriptor {fd} past its cap");
        }
        if fd == fileno::JOURNAL {
            self.journal.borrow_mut().extend_from_slice(bytes);
        } else {
            self.output
                .set(self.output.get().saturating_add(bytes.len()));
            tracing::debug!(target: "guest", output = ?String::from_utf8_lossy(bytes));
        }
        Ok(())
    }
}

impl Syscall for Host<'_> {
    fn host_read(&self, ctx: &mut impl SyscallContext, fd: u32, buf: &mut [u8]) -> Result<u32> {
        if fd == 0 {
            if buf.len() < 8 || !buf.len().is_multiple_of(WORD_SIZE) {
                bail!("invalid return read");
            }
            let (r0, r1) = self.returned.get();
            let (a0, rest) = buf.split_at_mut(WORD_SIZE);
            a0.copy_from_slice(&r0.to_le_bytes());
            rest.get_mut(..WORD_SIZE)
                .context("invalid return read")?
                .copy_from_slice(&r1.to_le_bytes());
            return Ok(8);
        }
        let name = peek_name(ctx, ByteAddr(fd))?;
        let mut to_guest = vec![0_u32; buf.len().div_ceil(WORD_SIZE)];
        self.returned.set(self.call(&name, ctx, &mut to_guest)?);
        let from: &[u8] = bytemuck::cast_slice(&to_guest);
        buf.iter_mut().zip(from).for_each(|(to, from)| *to = *from);
        Ok(u32::try_from(buf.len())?)
    }

    fn host_write(&self, _ctx: &mut impl SyscallContext, _fd: u32, buf: &[u8]) -> Result<u32> {
        Ok(u32::try_from(buf.len())?)
    }
}

/// Runs `image` on `stdin` within `cycle_budget` user cycles.
pub fn execute(
    image: MemoryImage,
    stdin: &[u8],
    cycle_budget: u64,
    output_cap: usize,
    journal_cap: usize,
) -> Result<PublicRun> {
    let host = Host {
        stdin,
        read: Cell::new(0),
        journal: RefCell::new(Vec::new()),
        output: Cell::new(0),
        output_cap,
        journal_cap,
        returned: Cell::new((0, 0)),
    };
    let result = Executor::new(image, &host, None, Vec::new(), None).run(
        DEFAULT_SEGMENT_LIMIT_PO2,
        MAX_INSN_CYCLES,
        CycleLimit::Hard(cycle_budget),
        |_| Ok(()),
    )?;
    let exit_code = exit_code(result.claim.terminate_state.as_ref())?;
    let journal = if result.claim.output.is_some_and(|d| d != Digest::ZERO) {
        host.journal.into_inner()
    } else {
        Vec::new()
    };
    Ok(PublicRun {
        journal,
        cycles: result.user_cycles,
        exit_code,
    })
}

fn exit_code(terminate: Option<&TerminateState>) -> Result<ExitCode> {
    let Some(term) = terminate else {
        return Ok(ExitCode::SystemSplit);
    };
    let user_exit = u32::from(term.a0.0);
    match u32::from(term.a0.1) {
        halt::TERMINATE => Ok(ExitCode::Halted(user_exit)),
        halt::PAUSE => Ok(ExitCode::Paused(user_exit)),
        other => bail!("Illegal halt type: {other}"),
    }
}

fn guest_bytes(
    ctx: &mut impl SyscallContext,
    ptr: usize,
    len: usize,
    cap: usize,
) -> Result<Vec<u8>> {
    let addr = ByteAddr(ctx.peek_register(ptr)?);
    let len = usize::try_from(ctx.peek_register(len)?)?;
    if len > cap {
        bail!("guest region of {len} bytes past its cap");
    }
    ctx.peek_region(addr, len)
}

fn peek_name(ctx: &mut impl SyscallContext, start: ByteAddr) -> Result<String> {
    let mut name = Vec::new();
    let mut addr = start;
    loop {
        let byte = ctx.peek_u8(addr)?;
        if byte == 0 {
            break;
        }
        if name.len() == MAX_NAME_LEN {
            bail!("host call name too long");
        }
        name.push(byte);
        addr = ByteAddr(
            addr.0
                .checked_add(1)
                .context("host call name past memory")?,
        );
    }
    String::from_utf8(name).context("host call name is not UTF-8")
}

fn words_len(words: &[u32]) -> Result<u32> {
    Ok(u32::try_from(
        words
            .len()
            .checked_mul(WORD_SIZE)
            .context("words overflow")?,
    )?)
}
