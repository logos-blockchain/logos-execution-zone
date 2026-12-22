//! Rewriter core: lifts linked RV32IM code, lays it out again at a new base, re-encodes every
//! address in it and finds the run starts.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
};

use anyhow::{Context as _, Result};

use crate::{
    check::START_UP,
    guards::{
        ADDI_S7, GP, JALR_S7, LUI_S7, OUT_OF_GAS, S7, S8, S10, SP, Step, TP, TRAP, exit_code,
        full_stack_check, jump_guard, memory_guard, stack_check,
    },
    riscv::{
        AUIPC, Access, BRANCH, BRANCH_REACH, JAL, JAL_REACH, JALR, LOAD, LUI, NOP, OP, OP_IMM,
        OPCODE_MASK, STORE, UNIMP, fits, imm_b, imm_i, imm_j, imm_u, is_allowed, rd, registers,
        rs1, set_b, set_i, set_j, set_rd, set_rs1, set_s, set_u,
    },
};

/// Registers compiled code must leave alone: they hold what the guards and gas counters need.
const RESERVED: [u32; 5] = [GP, TP, S7, S8, S10];
/// Size of one copy of all five exits.
const POOL_SIZE: u32 = 60;
/// The most bytes from one copy of the exits to the next. A guard is then at most half of this and
/// one copy away from the nearest exit of its kind, which a branch reaches.
const POOL_SPACING: u32 = 8000;
/// From this distance on, a copy goes after the next unconditional jump, where nothing has to jump
/// over it.
const POOL_WANTED: u32 = 6000;

/// Code as the linker left it.
pub struct Code {
    /// Address of the first instruction.
    pub base: u32,
    pub words: Vec<u32>,
    pub entry: u32,
    /// Values of the absolute relocations (`HI20`, `LO12_I`, `LO12_S`), by instruction address.
    pub absolute: BTreeMap<u32, u32>,
    /// Old addresses of the data. The end is included, because the heap starts there.
    pub data: RangeInclusive<u32>,
    /// How far the data moves. A multiple of 4 KB keeps the halves of an address consistent.
    pub data_shift: u32,
}

/// The address an instruction refers to. All but `Skip` and `Exit` are from before the rewrite.
#[derive(Clone, Copy)]
enum Fixup {
    None,
    Branch(u32),
    Jal(u32),
    Absolute(u32),
    /// The nearest exit with this status.
    Exit(u32),
    /// The end of the item.
    Skip,
}

type Instruction = (u32, Fixup);

/// Instructions that stay together: one from the program with its guard, or what replaces it.
struct Item {
    code: Vec<Instruction>,
    /// Old addresses that now lead here.
    labels: Vec<u32>,
}

impl Item {
    fn size(&self) -> Result<u32> {
        Ok(u32::try_from(self.code.len())?.wrapping_mul(4))
    }

    /// Whether a run ends here. A guard's branch to an exit doesn't end one.
    fn ends_run(&self) -> bool {
        self.code.last().is_some_and(|&(word, fixup)| {
            matches!(fixup, Fixup::Branch(_)) || matches!(word & OPCODE_MASK, JAL | JALR)
        })
    }

    /// Whether execution never goes on to the next item.
    fn never_continues(&self) -> bool {
        self.ends_run()
            && self
                .code
                .last()
                .is_some_and(|&(word, _)| registers(word)[0] == Some(0))
            && !self
                .code
                .iter()
                .any(|(_, fixup)| matches!(fixup, Fixup::Skip))
    }
}

/// Where items and exits go in the new code.
struct Layout {
    addrs: Vec<u32>,
    /// Items with a copy of the exits before them, and whether the code before jumps over it.
    pools: BTreeMap<usize, bool>,
    /// Address of every copy, the last one after all items.
    exits: Vec<u32>,
}

impl Layout {
    fn new(items: &[Item], base: u32) -> Result<Self> {
        let mut addrs = Vec::new();
        let mut pools = BTreeMap::new();
        let mut exits = Vec::new();
        let mut next = base;
        // The first guards only have exits after them.
        let mut last_pool = base.wrapping_sub(POOL_SPACING.div_euclid(2));
        let mut free = false;
        for (index, item) in items.iter().enumerate() {
            let size = item.size()?;
            let distance = next.wrapping_sub(last_pool);
            if index > 0
                && (distance.wrapping_add(size) > POOL_SPACING || (free && distance > POOL_WANTED))
            {
                if !free {
                    next = next.wrapping_add(4);
                }
                pools.insert(index, !free);
                exits.push(next);
                last_pool = next;
                next = next.wrapping_add(POOL_SIZE);
            }
            addrs.push(next);
            next = next.wrapping_add(size);
            free = item.never_continues();
        }
        exits.push(next);
        Ok(Self {
            addrs,
            pools,
            exits,
        })
    }

    /// Address of the exit with `status` nearest to `site`.
    fn exit(&self, status: u32, site: u32) -> Option<u32> {
        let offset = status.wrapping_sub(OUT_OF_GAS).wrapping_mul(12);
        self.exits
            .iter()
            .map(|pool| pool.wrapping_add(offset))
            .min_by_key(|exit| exit.abs_diff(site))
    }
}

/// Where the old code and data went.
pub struct Labels {
    /// The end is included so that an address one past the code is an error, not data.
    code: RangeInclusive<u32>,
    new: BTreeMap<u32, u32>,
    data: RangeInclusive<u32>,
    data_shift: u32,
    run_starts: BTreeSet<u32>,
}

impl Labels {
    /// New address of an old instruction something jumps to, which makes it a run start.
    pub fn target(&mut self, addr: u32) -> Result<u32> {
        let new = lookup(&self.new, addr)?;
        self.run_starts.insert(new);
        Ok(new)
    }

    /// New value of an address the program stores. Code it points to can be jumped to.
    pub fn moved(&mut self, addr: u32) -> Result<u32> {
        if self.code.contains(&addr) {
            return self.target(addr);
        }
        anyhow::ensure!(
            self.data.contains(&addr),
            "{addr:#x} is neither code nor data"
        );
        Ok(addr.wrapping_add(self.data_shift))
    }

    /// New addresses of the run starts found so far.
    pub const fn run_starts(&self) -> &BTreeSet<u32> {
        &self.run_starts
    }
}

pub struct Rewritten {
    pub words: Vec<u32>,
    pub entry: u32,
    pub labels: Labels,
}

fn lookup(new: &BTreeMap<u32, u32>, addr: u32) -> Result<u32> {
    new.get(&addr)
        .copied()
        .with_context(|| format!("{addr:#x} is not an instruction"))
}

/// risc0's `_start` up to its call: `la gp, __global_pointer$`, `la sp, STACK_TOP` and
/// `lw sp, 0(sp)`.
fn is_start_up(words: &[u32]) -> bool {
    matches!(words, [la_gp, add_gp, la_sp, add_sp, 0x0001_2103, ..]
        if la_gp & 0xfff == 0x197
            && add_gp & 0x000f_ffff == 0x0001_8193
            && la_sp & 0xfff == 0x117
            && add_sp & 0x000f_ffff == 0x0001_0113)
}

fn guard(steps: &[Step]) -> impl Iterator<Item = Instruction> {
    steps
        .iter()
        .map(|step| (step.word, step.exit.map_or(Fixup::None, Fixup::Exit)))
}

/// Puts the guard an instruction needs around it.
fn protect(word: u32, fixup: Fixup) -> Result<Vec<Instruction>> {
    let opcode = word & OPCODE_MASK;
    let writes_sp = registers(word)[0] == Some(SP);

    if let Some(access) = Access::decode(word) {
        anyhow::ensure!(!writes_sp, "sp is loaded from memory");
        // Data moves by a multiple of 4 KB, so an address stays as aligned as it was.
        let aligned = if let Fixup::Absolute(value) = fixup {
            value.is_multiple_of(access.size)
        } else {
            access.is_aligned()
        };
        if access.base == SP && aligned {
            return Ok(vec![(word, fixup)]);
        }
        let guarded = set_rs1(word, S7);
        let mut code = Vec::new();
        if aligned {
            code.extend(guard(&memory_guard(access.size, access.base)));
            code.push((guarded, fixup));
        } else {
            // The guard rounds the address down, so it has to see all of it.
            code.push((set_i(set_rs1(ADDI_S7, access.base), access.offset), fixup));
            code.extend(guard(&memory_guard(access.size, S7)));
            let no_offset = if opcode == LOAD {
                set_i(guarded, 0)
            } else {
                set_s(guarded, 0)
            };
            code.push((no_offset, Fixup::None));
        }
        return Ok(code);
    }

    if opcode == JALR {
        anyhow::ensure!(
            matches!(fixup, Fixup::None),
            "a computed jump has a relocation"
        );
        let mut code = Vec::new();
        let mut target = rs1(word);
        if imm_i(word) != 0 {
            code.push((set_i(set_rs1(ADDI_S7, target), imm_i(word)), Fixup::None));
            target = S7;
        }
        code.extend(guarded_jump(rd(word), target)?);
        return Ok(code);
    }

    if !writes_sp {
        return Ok(vec![(word, fixup)]);
    }
    let change = imm_i(word);
    if is_sp_change(word) && change.is_multiple_of(16) {
        let mut code = vec![(word, fixup)];
        code.extend(guard(&stack_check(change)));
        return Ok(code);
    }
    anyhow::ensure!(
        matches!(opcode, LUI | OP | OP_IMM),
        "unsupported write to sp"
    );
    let mut code = vec![(set_rd(word, S7), fixup)];
    code.extend(guard(&full_stack_check()));
    Ok(code)
}

/// Whether this is `addi sp, sp, C`.
const fn is_sp_change(word: u32) -> bool {
    word & 0x000f_ffff == set_rs1(set_rd(OP_IMM, SP), SP)
}

/// Jumps to the address in `target` through the jump guard, with the return address in `link`.
fn guarded_jump(link: u32, target: u32) -> Result<Vec<Instruction>> {
    anyhow::ensure!(link <= 1, "a computed jump links to x{link}, not to ra");
    let mut code: Vec<_> = guard(&jump_guard(target)).collect();
    code.push((set_rd(JALR_S7, link), Fixup::None));
    Ok(code)
}

/// Turns the code into items: replaces the start-up code, makes every `auipc` and `jalr` call a
/// `jal` and every `unimp` a jump to a trap exit, and adds the guards. With `pad`, a `nop` goes
/// before every item but the start-up code and takes its labels.
fn lift(code: &Code, pad: bool) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut labels = Vec::new();
    let mut addr = code.base;
    let mut rest = code.words.as_slice();
    while let Some((&word, after)) = rest.split_first() {
        let opcode = word & OPCODE_MASK;
        let mut taken = 1;
        labels.push(addr);
        let instructions = if addr == code.entry {
            anyhow::ensure!(
                is_start_up(rest),
                "the entry point {addr:#x} is not risc0's start-up code"
            );
            taken = 5;
            START_UP.map(|start| (start, Fixup::None)).to_vec()
        } else {
            let (new_word, fixup) = if opcode == AUIPC {
                let jalr = after
                    .first()
                    .copied()
                    .filter(|&next| next & OPCODE_MASK == JALR && rs1(next) == rd(word))
                    .with_context(|| format!("auipc at {addr:#x} is not part of a call"))?;
                taken = 2;
                let target = addr.wrapping_add(imm_u(word)).wrapping_add(imm_i(jalr));
                (set_rd(JAL, rd(jalr)), Fixup::Jal(target))
            } else if word == UNIMP {
                (JAL, Fixup::Exit(TRAP))
            } else if let Some(&value) = code.absolute.get(&addr) {
                (word, Fixup::Absolute(value))
            } else {
                let fixup = match opcode {
                    BRANCH => Fixup::Branch(addr.wrapping_add(imm_b(word))),
                    JAL => Fixup::Jal(addr.wrapping_add(imm_j(word))),
                    _ => Fixup::None,
                };
                (word, fixup)
            };
            anyhow::ensure!(
                is_allowed(new_word),
                "unsupported instruction {word:#010x} at {addr:#x}"
            );
            if let Some(reg) = registers(new_word)
                .into_iter()
                .flatten()
                .find(|reg| RESERVED.contains(reg))
            {
                anyhow::bail!("reserved register x{reg} is used at {addr:#x}");
            }
            // `addi sp, sp, 0` has no direction to check. Its labels go to the next instruction.
            if is_sp_change(new_word) && imm_i(new_word) == 0 {
                Vec::new()
            } else {
                protect(new_word, fixup)
                    .with_context(|| format!("instruction {word:#010x} at {addr:#x}"))?
            }
        };

        if !instructions.is_empty() {
            // The checker accepts the start-up code only right at the entry point.
            if pad && addr != code.entry {
                items.push(Item {
                    code: vec![(NOP, Fixup::None)],
                    labels: std::mem::take(&mut labels),
                });
            }
            items.push(Item {
                code: instructions,
                labels: std::mem::take(&mut labels),
            });
        }
        addr = addr.wrapping_add(u32::try_from(taken)?.wrapping_mul(4));
        rest = rest
            .get(taken..)
            .context("the code ends inside a replaced sequence")?;
    }
    Ok(items)
}

/// Replaces a branch or `jal` that doesn't reach its target with a longer form: the opposite branch
/// over a `jal`, or a computed jump. Returns whether it did.
fn widen(item: &mut Item, addr: u32, new: &BTreeMap<u32, u32>) -> Result<bool> {
    for (index, site) in (0..item.code.len()).zip((addr..).step_by(4)) {
        let (word, fixup) = item.code[index];
        let longer = match fixup {
            Fixup::Branch(target)
                if !fits(lookup(new, target)?.wrapping_sub(site), BRANCH_REACH) =>
            {
                vec![(word ^ 0x1000, Fixup::Skip), (JAL, Fixup::Jal(target))]
            }
            Fixup::Jal(target) if !fits(lookup(new, target)?.wrapping_sub(site), JAL_REACH) => {
                let mut far = vec![
                    (LUI_S7, Fixup::Absolute(target)),
                    (set_rs1(ADDI_S7, S7), Fixup::Absolute(target)),
                ];
                far.extend(guarded_jump(rd(word), S7)?);
                far
            }
            Fixup::None
            | Fixup::Branch(_)
            | Fixup::Jal(_)
            | Fixup::Absolute(_)
            | Fixup::Exit(_)
            | Fixup::Skip => continue,
        };
        item.code.splice(index..=index, longer);
        return Ok(true);
    }
    Ok(false)
}

/// Encodes the instruction at `site`, in an item that ends at `end`.
fn encode(
    (word, fixup): Instruction,
    site: u32,
    end: u32,
    layout: &Layout,
    labels: &mut Labels,
) -> Result<u32> {
    let target = match fixup {
        Fixup::None => return Ok(word),
        Fixup::Absolute(value) => {
            let value = labels.moved(value)?;
            return Ok(match word & OPCODE_MASK {
                LUI => set_u(word, value),
                LOAD | OP_IMM => set_i(word, value),
                STORE => set_s(word, value),
                _ => anyhow::bail!("relocation on an unexpected instruction at {site:#x}"),
            });
        }
        Fixup::Branch(target) | Fixup::Jal(target) => labels.target(target)?,
        Fixup::Exit(status) => layout.exit(status, site).context("no exits")?,
        Fixup::Skip => end,
    };
    let offset = target.wrapping_sub(site);
    let (reach, encoded) = if word & OPCODE_MASK == BRANCH {
        (BRANCH_REACH, set_b(word, offset))
    } else {
        (JAL_REACH, set_j(word, offset))
    };
    anyhow::ensure!(fits(offset, reach), "{site:#x} does not reach {target:#x}");
    Ok(encoded)
}

/// Lays the code out at `base` with its guards and exits, and re-encodes every address in it.
pub fn rewrite(code: &Code, base: u32, pad: bool) -> Result<Rewritten> {
    let mut items = lift(code, pad)?;

    // Widening moves everything after it, which can put other targets out of reach.
    let (layout, new) = loop {
        let layout = Layout::new(&items, base)?;
        let new: BTreeMap<_, _> = items
            .iter()
            .zip(&layout.addrs)
            .flat_map(|(item, &addr)| item.labels.iter().map(move |&label| (label, addr)))
            .collect();
        let mut widened = false;
        for (item, &addr) in items.iter_mut().zip(&layout.addrs) {
            widened |= widen(item, addr, &new)?;
        }
        if !widened {
            break (layout, new);
        }
    };

    let old_end = code
        .base
        .wrapping_add(u32::try_from(code.words.len())?.wrapping_mul(4));
    let mut labels = Labels {
        code: code.base..=old_end,
        new,
        data: code.data.clone(),
        data_shift: code.data_shift,
        run_starts: BTreeSet::new(),
    };
    let entry = labels.target(code.entry)?;

    let exits: Vec<_> = (OUT_OF_GAS..=TRAP).flat_map(exit_code).collect();
    let mut words = Vec::new();
    for (index, (item, &addr)) in items.iter().zip(&layout.addrs).enumerate() {
        if let Some(&jumped) = layout.pools.get(&index) {
            if jumped {
                words.push(set_j(JAL, POOL_SIZE.wrapping_add(4)));
            }
            words.extend(&exits);
            labels.run_starts.insert(addr);
        }
        let end = addr.wrapping_add(item.size()?);
        for (&instruction, site) in item.code.iter().zip((addr..).step_by(4)) {
            words.push(encode(instruction, site, end, &layout, &mut labels)?);
            if matches!(instruction.1, Fixup::Skip) {
                labels.run_starts.insert(site.wrapping_add(4));
            }
        }
        // The next run starts right after, unless exits follow.
        if item.ends_run() && !layout.exits.contains(&end) {
            labels.run_starts.insert(end);
        }
    }
    words.extend(&exits);
    Ok(Rewritten {
        words,
        entry,
        labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        check::check_code,
        layout::{CODE, GLOBALS},
    };

    const NEW: u32 = CODE.start;
    const OLD: u32 = 0x0020_0800;
    const OLD_DATA: u32 = 0x0021_d000;
    /// `jalr x0, 0(ra)`.
    const RET: u32 = 0x8067;
    const OLD_START_UP: [u32; 5] = [0x197, 0x0001_8193, 0x117, 0x0001_0113, 0x0001_2103];

    fn code(body: &[u32], absolute: &[(u32, u32)]) -> Code {
        Code {
            base: OLD,
            words: OLD_START_UP.iter().chain(body).copied().collect(),
            entry: OLD,
            absolute: absolute
                .iter()
                .map(|&(offset, value)| (OLD.wrapping_add(offset), value))
                .collect(),
            data: OLD_DATA..=OLD_DATA.wrapping_add(0x100),
            data_shift: GLOBALS.wrapping_sub(OLD_DATA),
        }
    }

    /// Start-up code, a call, `unimp`, and a function that loads a data and a code address.
    fn sample() -> Code {
        let data = OLD_DATA.wrapping_add(4);
        let function = OLD.wrapping_add(32);
        code(
            &[
                // +20: auipc ra, 0; jalr ra, 12(ra)
                0x97,
                set_i(0x0000_80e7, 12),
                UNIMP,
                // +32: lui a0, hi; addi a0, a0, lo
                set_u(0x537, data),
                set_i(0x0005_0513, data),
                // +40: beq x0, x0, -8
                set_b(BRANCH, 0_u32.wrapping_sub(8)),
                // +44: lui a1, hi; addi a1, a1, lo
                set_u(0x5b7, function),
                set_i(0x0005_8593, function),
                RET,
            ],
            &[(32, data), (36, data), (44, function), (48, function)],
        )
    }

    /// The checker's verdict on rewritten code.
    fn accepted(rewritten: &Rewritten) -> bool {
        let table: Vec<_> = (NEW..)
            .step_by(4)
            .zip(&rewritten.words)
            .map(|(addr, _)| u8::from(rewritten.labels.run_starts().contains(&addr)))
            .collect();
        check_code(&rewritten.words, &table, rewritten.entry).is_ok()
    }

    /// The new code of `body`, without the start-up code and the exits.
    fn rewritten_body(body: &[u32], absolute: &[(u32, u32)]) -> Vec<u32> {
        let rewritten = rewrite(&code(body, absolute), NEW, false).unwrap();
        assert!(accepted(&rewritten));
        let end = rewritten.words.len().checked_sub(15).unwrap();
        rewritten.words[START_UP.len()..end].to_vec()
    }

    #[test]
    fn rewrites_calls_unimp_and_addresses() {
        let rewritten = rewrite(&sample(), NEW, false).unwrap();
        let function = NEW.wrapping_add(24);
        let data = GLOBALS.wrapping_add(4);
        let mut expected = START_UP.to_vec();
        expected.extend([
            // +16: jal ra, function
            set_j(0xef, 8),
            // +20: jal x0, trap
            set_j(JAL, 112),
            // +24: the function
            set_u(0x537, data),
            set_i(0x0005_0513, data),
            set_b(BRANCH, 0_u32.wrapping_sub(8)),
            set_u(0x5b7, function),
            set_i(0x0005_8593, function),
        ]);
        // +44: the guarded return, with its branch at +64
        expected.extend(jump_guard(1).map(|step| {
            if step.exit.is_some() {
                set_b(step.word, 56)
            } else {
                step.word
            }
        }));
        expected.push(JALR_S7);
        // +84: the exits
        expected.extend((OUT_OF_GAS..=TRAP).flat_map(exit_code));
        assert_eq!(rewritten.words, expected);
        assert_eq!(rewritten.entry, NEW);
        let run_starts = [0, 20, 24, 36].map(|offset| NEW.wrapping_add(offset));
        assert_eq!(*rewritten.labels.run_starts(), BTreeSet::from(run_starts));
    }

    #[test]
    fn checker_accepts_rewritten_code() {
        assert!(accepted(&rewrite(&sample(), NEW, false).unwrap()));
        assert!(accepted(&rewrite(&sample(), NEW, true).unwrap()));
    }

    #[test]
    fn guards_loads_and_stores() {
        // lw a1, 8(s0) and lw ra, 12(sp): the second needs no guard.
        let aligned = rewritten_body(&[0x0084_2583, 0x00c1_2083, RET], &[]);
        assert_eq!(
            aligned[..4],
            [0x01a4_7bb3, 0x003b_ebb3, 0x008b_a583, 0x00c1_2083]
        );
        // sw a1, 2(s0): the guard has to see the whole address.
        let misaligned = rewritten_body(&[0x00b4_2123, RET], &[]);
        assert_eq!(
            misaligned[..4],
            [0x0024_0b93, 0x01ab_fbb3, 0x003b_ebb3, 0x00bb_a023]
        );
        // lui a0, hi; lw a1, lo(a0), at an address that is not a multiple of 4.
        let old = OLD_DATA.wrapping_add(6);
        let new = GLOBALS.wrapping_add(6);
        let load = set_i(0x0005_2583, old);
        let relocated = rewritten_body(&[set_u(0x537, old), load, RET], &[(20, old), (24, old)]);
        assert_eq!(
            relocated[..5],
            [
                set_u(0x537, new),
                set_i(0x0005_0b93, new),
                0x01ab_fbb3,
                0x003b_ebb3,
                0x000b_a583
            ]
        );
    }

    #[test]
    fn guards_the_stack_pointer_and_computed_jumps() {
        // addi sp, sp, 0 disappears, addi sp, sp, -16 gets the lower check.
        let lowered = rewritten_body(&[0x0001_0113, 0xff01_0113, RET], &[]);
        assert_eq!(lowered[..2], [0xff01_0113, 0x4000_1bb7]);
        assert_eq!(lowered.len(), 13);
        // sub sp, sp, t0 goes through s7.
        let computed = rewritten_body(&[0x4051_0133, RET], &[]);
        assert_eq!(computed[..2], [0x4051_0bb3, 0x00fb_fc13]);
        assert_eq!(computed[7], 0x000b_8113);
        // jalr ra, 8(a0): addi s7, a0, 8; the guard reads s7; jalr ra, 0(s7).
        let call = rewritten_body(&[0x0085_00e7, RET], &[]);
        assert_eq!(call[..2], [0x0085_0b93, 0x00ab_9b93]);
        assert_eq!(call[10], 0x000b_80e7);
    }

    #[test]
    fn every_guard_reaches_an_exit() {
        // 6000 stack changes are 72 KB of guarded code.
        let mut body = [0xff01_0113, 0x0101_0113].repeat(3000);
        body.push(RET);
        assert!(accepted(&rewrite(&code(&body, &[]), NEW, false).unwrap()));
        assert!(accepted(&rewrite(&code(&body, &[]), NEW, true).unwrap()));
    }

    #[test]
    fn branch_out_of_reach_becomes_opposite_branch_over_jal() {
        let mut body = vec![NOP; 514];
        // beq x0, x0 to the last instruction
        body[0] = set_b(BRANCH, 0x804);
        body[513] = RET;
        let rewritten = rewrite(&code(&body, &[]), NEW, true).unwrap();
        // bne x0, x0, +8, at +20
        assert_eq!(rewritten.words[5], set_b(BRANCH ^ 0x1000, 8));
        // jal at +24 to the nop of the last instruction, at +4188: 512 pairs and a copy of the
        // exits with the jump over it lie between.
        assert_eq!(rewritten.words[6], set_j(JAL, 0x1044));
        assert!(accepted(&rewritten));
    }

    #[test]
    fn call_out_of_reach_goes_through_the_jump_guard() {
        // auipc ra, hi; jalr ra, lo(ra) to the last instruction, over 1 MB away.
        let count = 0x0004_1000_u32;
        let offset = count.wrapping_add(2).wrapping_mul(4);
        let mut body = vec![set_u(0x97, offset), set_i(0x0000_80e7, offset)];
        body.extend(std::iter::repeat_n(NOP, usize::try_from(count).unwrap()));
        body.push(RET);
        let rewritten = rewrite(&code(&body, &[]), NEW, false).unwrap();
        assert_eq!(rewritten.words[4] & 0xfff, LUI_S7);
        assert_eq!(rewritten.words[15], 0x000b_80e7);
        assert!(accepted(&rewritten));
    }

    #[test]
    fn rejects_code_it_cannot_rewrite() {
        // An address that is neither code nor data.
        let stray = code(&[0x537, RET], &[(20, 0x1000)]);
        assert!(rewrite(&stray, NEW, false).is_err());
        for word in [
            0x517,       // auipc that is not a call
            0x01a4_7bb3, // and s7, s0, s10
            0x0002_0513, // mv a0, tp
            0x0005_2103, // lw sp, 0(a0)
            0x0005_02e7, // jalr t0, 0(a0)
        ] {
            let result = rewrite(&code(&[word, RET], &[]), NEW, false);
            assert!(result.is_err(), "{word:#010x}");
        }
        // Different start-up code.
        let mut other = code(&[RET], &[]);
        other.words[4] = NOP;
        assert!(rewrite(&other, NEW, false).is_err());
    }
}
