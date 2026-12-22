//! Runs 700 Keccak permutations: past one batch at height 17 (655) and within one at height 18
//! (1,310), so the executor's batch height decides whether the guest flushes once or twice.
fn main() {
    let keccak = keccak::Keccak::new();
    let mut state = [0; 25];
    for _ in 0..700 {
        keccak.with_f1600(|f1600| f1600(&mut state));
    }
    risc0_zkvm::guest::env::commit_slice(&state[0].to_le_bytes());
}
