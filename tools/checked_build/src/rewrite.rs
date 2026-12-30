//! Rewriter core: lifts linked RV32IM code, adds guards, gas counters and exits, lays it out again
//! at a new base and re-encodes every address in it.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
};

use anyhow::{Context as _, Result};

use crate::{
    check::START_UP,
    guards::{
        ADDI_S7, GP, JALR_S7, LUI_S7, MAX_RUN_COST, OUT_OF_GAS, S7, S8, S10, SP, Step, TP, TRAP,
        counter, exit_code, full_stack_check, jump_guard, memory_guard, stack_check,
    },
    riscv::{
        AUIPC, Access, BRANCH, BRANCH_REACH, JAL, JAL_REACH, JALR, LOAD, LUI, NOP, OP, OP_IMM,
        OPCODE_MASK, STORE, UNIMP, fits, imm_b, imm_i, imm_j, imm_u, is_allowed, rd, registers,
        rs1, set_b, set_i, set_j, set_rd, set_rs1, set_s, set_u,
    },
};

/// Registers compiled code must leave alone: they hold what the guards and gas counters need.
const RESERVED: [u32; 5] = [GP, TP, S7, S8, S10];
/// Size of a gas counter.
const COUNTER_SIZE: u32 = 8;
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
    /// Addresses the data holds. Code they point to can be jumped to.
    pub pointers: BTreeSet<u32>,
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
    /// The item after the next one.
    Skip,
}

type Instruction = (u32, Fixup);

/// Instructions that stay together: one from the program with its guard, or what replaces it.
struct Item {
    code: Vec<Instruction>,
    /// Old addresses that now lead here.
    labels: Vec<u32>,
    /// How many of the instructions the checker counts as gas.
    cost: u32,
    /// Instructions that go before the counter if a run starts here. Only the start-up code has
    /// any.
    before_counter: usize,
}

impl Item {
    fn size(&self) -> Result<u32> {
        Ok(u32::try_from(self.code.len())?.wrapping_mul(4))
    }

    /// Whether a run ends here. A guard's branch to an exit doesn't end one.
    fn ends_run(&self) -> bool {
        self.code.last().is_some_and(|&(word, fixup)| {
            matches!(fixup, Fixup::Branch(_) | Fixup::Skip)
                || matches!(word & OPCODE_MASK, JAL | JALR)
        })
    }

    /// Whether execution never goes on to the next item.
    fn never_continues(&self) -> bool {
        self.code.last().is_some_and(|&(word, _)| {
            matches!(word & OPCODE_MASK, JAL | JALR) && registers(word)[0] == Some(0)
        })
    }
}

/// Where items, counters and exits go in the new code.
struct Layout {
    base: u32,
    /// Address of every item, which is its counter's if a run starts there.
    addrs: Vec<u32>,
    /// Items that start a run, with the run's cost.
    runs: BTreeMap<usize, u32>,
    /// Items with a copy of the exits before them: the copy's address, and how many instructions
    /// before it jump over it. That is none if the code before never gets there, a `jal` that ends
    /// the run it is in, or a counter and a `jal` as a run of their own.
    pools: BTreeMap<usize, (u32, u32)>,
    /// Address of the last copy, after all items.
    end: u32,
}

impl Layout {
    /// `targets` are the old addresses that something jumps to or stores.
    fn new(items: &[Item], base: u32, targets: &BTreeSet<u32>) -> Result<Self> {
        let mut addrs = Vec::new();
        let mut runs = BTreeMap::new();
        let mut pools = BTreeMap::new();
        let mut next = base;
        // The first guards only have exits after them.
        let mut last_pool = base.wrapping_sub(POOL_SPACING.div_euclid(2));
        // Whether the item before never continues, and whether it ended its run.
        let mut free = false;
        let mut ended = true;
        // The open run and its cost so far.
        let mut open = None;
        let mut cost = 0_u32;
        for (index, item) in items.iter().enumerate() {
            let size = item.size()?;
            // A run stays one below the most a counter charges, for a jump over a copy.
            let mut starts = ended
                || item.labels.iter().any(|label| targets.contains(label))
                || cost.saturating_add(item.cost) >= MAX_RUN_COST;
            let distance = next.wrapping_sub(last_pool);
            let needed = distance.wrapping_add(size).wrapping_add(COUNTER_SIZE);
            if index > 0 && (needed > POOL_SPACING || (free && distance > POOL_WANTED)) {
                let jump: u32 = if free {
                    0
                } else if ended {
                    3
                } else {
                    cost = cost.saturating_add(1);
                    1
                };
                next = next.wrapping_add(jump.wrapping_mul(4));
                pools.insert(index, (next, jump));
                last_pool = next;
                next = next.wrapping_add(POOL_SIZE);
                starts = true;
            }
            addrs.push(next);
            if starts {
                if let Some(run) = open.replace(index) {
                    runs.insert(run, cost);
                }
                cost = 0;
                next = next.wrapping_add(COUNTER_SIZE);
            }
            cost = cost.saturating_add(item.cost);
            next = next.wrapping_add(size);
            free = item.never_continues();
            ended = item.ends_run();
        }
        if let Some(run) = open {
            runs.insert(run, cost);
        }
        Ok(Self {
            base,
            addrs,
            runs,
            pools,
            end: next,
        })
    }

    /// Address of instruction `at` of item `index`.
    fn site(&self, index: usize, item: &Item, at: usize) -> Result<u32> {
        let addr = self.addrs.get(index).context("no such item")?;
        let counter = if self.runs.contains_key(&index) && at >= item.before_counter {
            COUNTER_SIZE
        } else {
            0
        };
        Ok(addr
            .wrapping_add(u32::try_from(at)?.wrapping_mul(4))
            .wrapping_add(counter))
    }

    /// Address of the next instruction of code that so far is `words`.
    fn here(&self, words: &[u32]) -> Result<u32> {
        Ok(self
            .base
            .wrapping_add(u32::try_from(words.len())?.wrapping_mul(4)))
    }

    /// Address of the exit with `status` nearest to `site`.
    fn exit(&self, status: u32, site: u32) -> Option<u32> {
        let offset = status.wrapping_sub(OUT_OF_GAS).wrapping_mul(12);
        self.pools
            .values()
            .map(|&(pool, _)| pool)
            .chain([self.end])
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
}

impl Labels {
    /// New address of an old instruction.
    pub fn target(&self, addr: u32) -> Result<u32> {
        lookup(&self.new, addr)
    }

    /// New value of an address the program stores.
    pub fn moved(&self, addr: u32) -> Result<u32> {
        if self.code.contains(&addr) {
            return self.target(addr);
        }
        anyhow::ensure!(
            self.data.contains(&addr),
            "{addr:#x} is neither code nor data"
        );
        Ok(addr.wrapping_add(self.data_shift))
    }
}

pub struct Rewritten {
    pub words: Vec<u32>,
    pub entry: u32,
    pub labels: Labels,
    /// New addresses of the run starts.
    pub run_starts: BTreeSet<u32>,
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

/// Puts the guard an instruction needs around it. Returns the code and its cost.
fn protect(word: u32, fixup: Fixup) -> Result<(Vec<Instruction>, u32)> {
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
            return Ok((vec![(word, fixup)], 1));
        }
        let guarded = set_rs1(word, S7);
        let mut code = Vec::new();
        if aligned {
            code.extend(guard(&memory_guard(access.size, access.base)));
            code.push((guarded, fixup));
        } else {
            // The guard rounds the address down, so it has to see all of it. This `addi` is part of
            // the guard and free.
            code.push((set_i(set_rs1(ADDI_S7, access.base), access.offset), fixup));
            code.extend(guard(&memory_guard(access.size, S7)));
            let no_offset = if opcode == LOAD {
                set_i(guarded, 0)
            } else {
                set_s(guarded, 0)
            };
            code.push((no_offset, Fixup::None));
        }
        return Ok((code, 1));
    }

    if opcode == JALR {
        anyhow::ensure!(
            matches!(fixup, Fixup::None),
            "a computed jump has a relocation"
        );
        let mut code = Vec::new();
        let mut target = rs1(word);
        let cost = if imm_i(word) != 0 {
            code.push((set_i(set_rs1(ADDI_S7, target), imm_i(word)), Fixup::None));
            target = S7;
            2
        } else {
            1
        };
        code.extend(guarded_jump(rd(word), target)?);
        return Ok((code, cost));
    }

    if !writes_sp {
        return Ok((vec![(word, fixup)], 1));
    }
    let change = imm_i(word);
    if is_sp_change(word) && change.is_multiple_of(16) {
        let mut code = vec![(word, fixup)];
        code.extend(guard(&stack_check(change)));
        return Ok((code, 1));
    }
    anyhow::ensure!(
        matches!(opcode, LUI | OP | OP_IMM),
        "unsupported write to sp"
    );
    let mut code = vec![(set_rd(word, S7), fixup)];
    code.extend(guard(&full_stack_check()));
    Ok((code, 1))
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

/// What replaces the instruction at `addr`, with its guard and its cost: every `auipc` and `jalr`
/// call becomes a `jal` and every `unimp` a jump to a trap exit. Also returns how many
/// instructions it replaces.
fn replace(
    code: &Code,
    addr: u32,
    word: u32,
    after: &[u32],
) -> Result<(Vec<Instruction>, u32, usize)> {
    let opcode = word & OPCODE_MASK;
    let mut taken = 1;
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
        return Ok((Vec::new(), 0, taken));
    }
    let (instructions, cost) = protect(new_word, fixup)
        .with_context(|| format!("instruction {word:#010x} at {addr:#x}"))?;
    Ok((instructions, cost, taken))
}

/// Turns the code into items: replaces the start-up code and every instruction that needs it, and
/// adds the guards. With `pad`, a `nop` goes before every item but the start-up code and takes its
/// labels.
fn lift(code: &Code, pad: bool) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut labels = Vec::new();
    let mut addr = code.base;
    let mut rest = code.words.as_slice();
    while let Some((&word, after)) = rest.split_first() {
        labels.push(addr);
        // The checker accepts the start-up code only right at the entry point, before its counter.
        let is_entry = addr == code.entry;
        let (instructions, cost, taken) = if is_entry {
            anyhow::ensure!(
                is_start_up(rest),
                "the entry point {addr:#x} is not risc0's start-up code"
            );
            (START_UP.map(|start| (start, Fixup::None)).to_vec(), 0, 5)
        } else {
            replace(code, addr, word, after)?
        };

        if !instructions.is_empty() {
            if pad && !is_entry {
                items.push(Item {
                    code: vec![(NOP, Fixup::None)],
                    labels: std::mem::take(&mut labels),
                    cost: 1,
                    before_counter: 0,
                });
            }
            let before_counter = if is_entry { instructions.len() } else { 0 };
            items.push(Item {
                code: instructions,
                labels: std::mem::take(&mut labels),
                cost,
                before_counter,
            });
        }
        addr = addr.wrapping_add(u32::try_from(taken)?.wrapping_mul(4));
        rest = rest
            .get(taken..)
            .context("the code ends inside a replaced sequence")?;
    }
    Ok(items)
}

/// Replaces every branch and `jal` that doesn't reach its target with a longer form: the opposite
/// branch over a `jal` in an item of its own, or a computed jump. Returns whether it replaced any.
fn widen(items: Vec<Item>, layout: &Layout, new: &BTreeMap<u32, u32>) -> Result<(Vec<Item>, bool)> {
    let mut widened = false;
    let mut longer = Vec::with_capacity(items.len());
    for (index, mut item) in items.into_iter().enumerate() {
        // A branch or `jal` of the program is the last instruction of its item.
        let Some(&(word, fixup)) = item.code.last() else {
            longer.push(item);
            continue;
        };
        let site = layout.site(index, &item, item.code.len().saturating_sub(1))?;
        let mut jump = None;
        match fixup {
            Fixup::Branch(target)
                if !fits(lookup(new, target)?.wrapping_sub(site), BRANCH_REACH) =>
            {
                item.code.pop();
                item.code.push((word ^ 0x1000, Fixup::Skip));
                jump = Some(Item {
                    code: vec![(JAL, Fixup::Jal(target))],
                    labels: Vec::new(),
                    cost: 1,
                    before_counter: 0,
                });
            }
            Fixup::Jal(target) if !fits(lookup(new, target)?.wrapping_sub(site), JAL_REACH) => {
                item.code.pop();
                item.code.push((LUI_S7, Fixup::Absolute(target)));
                item.code
                    .push((set_rs1(ADDI_S7, S7), Fixup::Absolute(target)));
                item.code.extend(guarded_jump(rd(word), S7)?);
                // The two instructions that load the target are counted.
                item.cost = item.cost.saturating_add(2);
            }
            Fixup::None
            | Fixup::Branch(_)
            | Fixup::Jal(_)
            | Fixup::Absolute(_)
            | Fixup::Exit(_)
            | Fixup::Skip => {
                longer.push(item);
                continue;
            }
        }
        widened = true;
        longer.push(item);
        longer.extend(jump);
    }
    Ok((longer, widened))
}

/// Appends an instruction, encoded for where it lands. `skip` is the address of the item after the
/// next one.
fn push(
    words: &mut Vec<u32>,
    (word, fixup): Instruction,
    skip: Option<u32>,
    layout: &Layout,
    labels: &Labels,
) -> Result<()> {
    let site = layout.here(words)?;
    let target = match fixup {
        Fixup::None => {
            words.push(word);
            return Ok(());
        }
        Fixup::Absolute(value) => {
            let value = labels.moved(value)?;
            words.push(match word & OPCODE_MASK {
                LUI => set_u(word, value),
                LOAD | OP_IMM => set_i(word, value),
                STORE => set_s(word, value),
                _ => anyhow::bail!("relocation on an unexpected instruction at {site:#x}"),
            });
            return Ok(());
        }
        Fixup::Branch(target) | Fixup::Jal(target) => labels.target(target)?,
        Fixup::Exit(status) => layout.exit(status, site).context("no exits")?,
        Fixup::Skip => skip.context("a branch is the last instruction of the code")?,
    };
    let offset = target.wrapping_sub(site);
    let (reach, encoded) = if word & OPCODE_MASK == BRANCH {
        (BRANCH_REACH, set_b(word, offset))
    } else {
        (JAL_REACH, set_j(word, offset))
    };
    anyhow::ensure!(fits(offset, reach), "{site:#x} does not reach {target:#x}");
    words.push(encoded);
    Ok(())
}

/// Appends the counter of a run that costs `cost`.
fn charge(words: &mut Vec<u32>, cost: u32, layout: &Layout, labels: &Labels) -> Result<()> {
    anyhow::ensure!(
        (1..=MAX_RUN_COST).contains(&cost),
        "the run at {:#x} costs {cost}",
        layout.here(words)?
    );
    for instruction in guard(&counter(cost)) {
        push(words, instruction, None, layout, labels)?;
    }
    Ok(())
}

/// Lays the code out at `base` with its guards, counters and exits, and re-encodes every address
/// in it.
pub fn rewrite(code: &Code, base: u32, pad: bool) -> Result<Rewritten> {
    let mut items = lift(code, pad)?;
    // Whatever can be jumped to starts a run.
    let mut targets = code.pointers.clone();
    targets.insert(code.entry);
    targets.extend(items.iter().flat_map(|item| &item.code).filter_map(
        |&(_, fixup)| match fixup {
            Fixup::Branch(target) | Fixup::Jal(target) | Fixup::Absolute(target) => Some(target),
            Fixup::None | Fixup::Exit(_) | Fixup::Skip => None,
        },
    ));

    // Widening moves everything after it, which can put other targets out of reach.
    let (layout, new) = loop {
        let layout = Layout::new(&items, base, &targets)?;
        let new: BTreeMap<_, _> = items
            .iter()
            .zip(&layout.addrs)
            .flat_map(|(item, &addr)| item.labels.iter().map(move |&label| (label, addr)))
            .collect();
        let widened;
        (items, widened) = widen(items, &layout, &new)?;
        if !widened {
            break (layout, new);
        }
    };

    let old_end = code
        .base
        .wrapping_add(u32::try_from(code.words.len())?.wrapping_mul(4));
    let labels = Labels {
        code: code.base..=old_end,
        new,
        data: code.data.clone(),
        data_shift: code.data_shift,
    };

    let exits: Vec<_> = (OUT_OF_GAS..=TRAP).flat_map(exit_code).collect();
    let mut run_starts = BTreeSet::new();
    let mut words = Vec::new();
    for (index, (item, &addr)) in items.iter().zip(&layout.addrs).enumerate() {
        if let Some(&(pool, jump)) = layout.pools.get(&index) {
            if jump == 3 {
                run_starts.insert(layout.here(&words)?);
                charge(&mut words, 1, &layout, &labels)?;
            }
            if jump > 0 {
                words.push(set_j(JAL, POOL_SIZE.wrapping_add(4)));
            }
            anyhow::ensure!(layout.here(&words)? == pool, "exits are not at {pool:#x}");
            words.extend(&exits);
        }
        anyhow::ensure!(layout.here(&words)? == addr, "code is not at {addr:#x}");

        let cost = layout.runs.get(&index).copied();
        if cost.is_some() {
            run_starts.insert(addr);
        }
        let skip = layout.addrs.get(index.saturating_add(2)).copied();
        let (before, after) = item
            .code
            .split_at_checked(item.before_counter)
            .context("an item is shorter than its start")?;
        for &instruction in before {
            push(&mut words, instruction, skip, &layout, &labels)?;
        }
        if let Some(cost) = cost {
            charge(&mut words, cost, &layout, &labels)?;
        }
        for &instruction in after {
            push(&mut words, instruction, skip, &layout, &labels)?;
        }
    }
    anyhow::ensure!(
        layout.here(&words)? == layout.end,
        "the code has a wrong size"
    );
    words.extend(&exits);
    Ok(Rewritten {
        words,
        entry: labels.target(code.entry)?,
        labels,
        run_starts,
    })
}

#[cfg(test)]
mod tests {
    use rv32_asm::rv32;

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
            pointers: BTreeSet::new(),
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
            .map(|(addr, _)| u8::from(rewritten.run_starts.contains(&addr)))
            .collect();
        check_code(&rewritten.words, &table, rewritten.entry).is_ok()
    }

    /// A guard's instructions, with its branch going `offset` bytes ahead.
    fn reaching(steps: &[Step], offset: u32) -> Vec<u32> {
        steps
            .iter()
            .map(|step| step.exit.map_or(step.word, |_| set_b(step.word, offset)))
            .collect()
    }

    /// The new code of `body`, without the start-up code, the entry's counter and the exits.
    fn rewritten_body(body: &[u32], absolute: &[(u32, u32)]) -> Vec<u32> {
        let rewritten = rewrite(&code(body, absolute), NEW, false).unwrap();
        assert!(accepted(&rewritten));
        let end = rewritten.words.len().checked_sub(15).unwrap();
        rewritten.words[START_UP.len().wrapping_add(2)..end].to_vec()
    }

    #[test]
    fn rewrites_calls_unimp_and_addresses() {
        let rewritten = rewrite(&sample(), NEW, false).unwrap();
        let function = NEW.wrapping_add(44);
        let data = GLOBALS.wrapping_add(4);
        let mut expected = START_UP.to_vec();
        // +20: the entry's run, a call. The exits are at +120.
        expected.extend(reaching(&counter(1), 96));
        expected.push(set_j(0xef, 16));
        // +32: what was unimp, a jump to the trap exit at +168.
        expected.extend(reaching(&counter(1), 84));
        expected.push(set_j(JAL, 128));
        // +44: the function, up to its branch back to +44.
        expected.extend(reaching(&counter(3), 72));
        expected.extend([
            set_u(0x537, data),
            set_i(0x0005_0513, data),
            set_b(BRANCH, 0_u32.wrapping_sub(16)),
        ]);
        // +64: the rest of the function. The guard of its return branches at +100.
        expected.extend(reaching(&counter(3), 52));
        expected.extend([set_u(0x5b7, function), set_i(0x0005_8593, function)]);
        expected.extend(reaching(&jump_guard(1), 56));
        expected.push(JALR_S7);
        expected.extend((OUT_OF_GAS..=TRAP).flat_map(exit_code));
        assert_eq!(rewritten.words, expected);
        assert_eq!(rewritten.entry, NEW);
        let run_starts = [0, 32, 44, 64].map(|offset| NEW.wrapping_add(offset));
        assert_eq!(rewritten.run_starts, BTreeSet::from(run_starts));
    }

    #[test]
    fn checker_accepts_rewritten_code() {
        assert!(accepted(&rewrite(&sample(), NEW, false).unwrap()));
        assert!(accepted(&rewrite(&sample(), NEW, true).unwrap()));
    }

    #[test]
    fn guards_loads_and_stores() {
        // The load from the stack needs no guard.
        let aligned = rewritten_body(&rv32![lw a1, 8(s0); lw ra, 12(sp); ret], &[]);
        assert_eq!(
            aligned[..4],
            rv32![and s7, s0, s10; or s7, s7, gp; lw a1, 8(s7); lw ra, 12(sp)]
        );
        // With a misaligned offset the guard has to see the whole address.
        let misaligned = rewritten_body(&rv32![sw a1, 2(s0); ret], &[]);
        assert_eq!(
            misaligned[..4],
            rv32![addi s7, s0, 2; and s7, s7, s10; or s7, s7, gp; sw a1, 0(s7)]
        );
        // lui a0, hi; lw a1, lo(a0), at an address that is not a multiple of 4.
        let old = OLD_DATA.wrapping_add(6);
        let new = GLOBALS.wrapping_add(6);
        let load = set_i(0x0005_2583, old);
        let relocated = rewritten_body(&[set_u(0x537, old), load, RET], &[(20, old), (24, old)]);
        assert_eq!(
            relocated[..5],
            rv32![
                .word set_u(0x537, new); // lui a0, hi
                .word set_i(0x0005_0b93, new); // addi s7, a0, lo
                and s7, s7, s10;
                or s7, s7, gp;
                lw a1, 0(s7);
            ]
        );
    }

    #[test]
    fn guards_the_stack_pointer_and_computed_jumps() {
        // A change by 0 disappears, and one downwards gets the lower check.
        let lowered = rewritten_body(&rv32![addi sp, sp, 0; addi sp, sp, -16; ret], &[]);
        assert_eq!(lowered[..2], rv32![addi sp, sp, -16; lui s7, 0x4_0001]);
        assert_eq!(lowered.len(), 13);
        // A change by a register goes through s7.
        let computed = rewritten_body(&rv32![sub sp, sp, t0; ret], &[]);
        assert_eq!(computed[..2], rv32![sub s7, sp, t0; andi s8, s7, 15]);
        assert_eq!([computed[7]], rv32![mv sp, s7]);
        // A call with an offset: the target goes to s7, which the guard reads.
        let call = rewritten_body(&rv32![jalr ra, 8(a0); ret], &[]);
        assert_eq!(call[..2], rv32![addi s7, a0, 8; slli s7, s7, 10]);
        assert_eq!([call[10]], rv32![jalr ra, 0(s7)]);
    }

    #[test]
    fn every_guard_reaches_an_exit() {
        // 6000 stack changes are 72 KB of guarded code.
        let mut body = rv32![addi sp, sp, -16; addi sp, sp, 16].repeat(3000);
        body.push(RET);
        assert!(accepted(&rewrite(&code(&body, &[]), NEW, false).unwrap()));
        assert!(accepted(&rewrite(&code(&body, &[]), NEW, true).unwrap()));
    }

    #[test]
    fn long_runs_are_split_and_stored_addresses_start_runs() {
        let mut body = vec![NOP; 5001];
        body[5000] = RET;
        let mut long = code(&body, &[]);
        // The data holds the address of the third nop.
        let stored = OLD.wrapping_add(28);
        long.pointers.insert(stored);
        for pad in [false, true] {
            let rewritten = rewrite(&long, NEW, pad).unwrap();
            assert!(accepted(&rewritten));
            let moved = rewritten.labels.moved(stored).unwrap();
            assert!(rewritten.run_starts.contains(&moved));
        }
    }

    #[test]
    fn branch_out_of_reach_becomes_opposite_branch_over_jal() {
        let mut body = vec![NOP; 514];
        // beq x0, x0 to the last instruction
        body[0] = set_b(BRANCH, 0x804);
        body[513] = RET;
        let rewritten = rewrite(&code(&body, &[]), NEW, true).unwrap();
        // After the start-up code and its counter come a nop and, at +32, bne x0, x0 over the run
        // that holds the jal: a counter and, at +44, the jal.
        assert_eq!(rewritten.words[8], set_b(BRANCH ^ 0x1000, 16));
        let target = rewritten.labels.target(OLD.wrapping_add(2072)).unwrap();
        let offset = target.wrapping_sub(NEW.wrapping_add(44));
        assert_eq!(rewritten.words[11], set_j(JAL, offset));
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
        // After the start-up code and its counter: lui s7, addi s7, the guard and jalr ra.
        assert_eq!(rewritten.words[7] & 0xfff, LUI_S7);
        assert_eq!([rewritten.words[18]], rv32![jalr ra, 0(s7)]);
        assert!(accepted(&rewritten));
    }

    #[test]
    fn rejects_code_it_cannot_rewrite() {
        // An address that is neither code nor data.
        let stray = code(&[0x537, RET], &[(20, 0x1000)]);
        assert!(rewrite(&stray, NEW, false).is_err());
        for word in rv32![
            auipc a0, 0; // not a call
            and s7, s0, s10;
            mv a0, tp;
            lw sp, 0(a0);
            jalr t0, 0(a0);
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
